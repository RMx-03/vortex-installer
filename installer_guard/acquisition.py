"""Two independently measured in-memory fixture transfers. Production transport is disabled."""
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import io
import json
import os
import re
import secrets
import stat
from urllib.parse import urlsplit

from .relay import HOSTS
from .retention import Inventory, _identity, _json


class AcquisitionError(ValueError):
    """Expose only fixed error codes to fixture callers."""


_MAX_BODY = 1024 * 1024
_MAX_RECORD = 16384
_CHUNK = 65536
_VERIFIED = "retained-readback-verified"


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    url: str
    headers: list
    stream: object


class FixtureTransport:
    """At most 43 distinct one-use responses, with a combined 1 MiB body ceiling."""

    __slots__ = ("_responses", "opens")

    def __init__(self, response):
        values = response if type(response) is tuple else (response,)
        if not 0 < len(values) <= 43:
            raise AcquisitionError("E_FIXTURE_RESPONSE")
        self._responses = {}
        self.opens = 0
        for item in values:
            if (type(item) is not Response or type(item.url) is not str
                    or len(item.url) > 4096 or item.url in self._responses):
                raise AcquisitionError("E_FIXTURE_RESPONSE")
            self._responses[item.url] = item

    def check_memory(self, memory_budget):
        # seek/tell never copy the buffer. Call the exact built-in descriptors so
        # user-defined readers, overrides and close callbacks cannot block here.
        remaining = min(_MAX_BODY, memory_budget // 4)
        for item in self._responses.values():
            stream = item.stream
            if type(stream) is not io.BytesIO or io.BytesIO.tell(stream) != 0:
                raise AcquisitionError("E_FIXTURE_STREAM")
            length = io.BytesIO.seek(stream, 0, os.SEEK_END)
            io.BytesIO.seek(stream, 0)
            remaining -= length
            if remaining < 0:
                raise AcquisitionError("E_FIXTURE_MEMORY")

    def open(self, url):
        if url not in self._responses:
            raise AcquisitionError("E_FIXTURE_RESPONSE")
        self.opens += 1
        return self._responses.pop(url)


@dataclass(frozen=True, slots=True)
class AcquisitionReceipt:
    scope: str
    artifact_sha256: str
    original_url: str
    package: str
    version: str
    size_bytes: int
    source_sha: str
    inventory_sha: str
    ca_sha: str
    reused: bool
    installed_verified: bool = field(default=False, init=False)


def _response_header_size(response, row):
    if (type(response.status) is not int or response.status != 200
            or response.url != row["url"] or type(response.headers) is not list
            or len(response.headers) > 32):
        raise AcquisitionError("E_HTTP")
    size = len(b"HTTP/1.1 200 OK\r\n\r\n")
    headers = {}
    for pair in response.headers:
        if type(pair) not in (tuple, list) or len(pair) != 2:
            raise AcquisitionError("E_HTTP")
        key, value = pair
        if (type(key) is not str or type(value) is not str or len(key) > 64
                or len(value) > 1024 or not re.fullmatch(r"[A-Za-z0-9-]+", key)
                or any(ord(c) < 32 or ord(c) > 126 for c in value)):
            raise AcquisitionError("E_HTTP")
        size += len(key) + len(value) + 4
        if size > 8192 or key.lower() in headers:
            raise AcquisitionError("E_HTTP")
        headers[key.lower()] = value
    if ("location" in headers or "transfer-encoding" in headers
            or headers.get("content-encoding", "identity") != "identity"
            or headers.get("content-length", str(row["size_bytes"])) != str(row["size_bytes"])):
        raise AcquisitionError("E_HTTP")
    return size


def _check_phase(parent, phase):
    parent.account("down", 0)  # Validate the durable deadline even on cache reuse.
    if parent.snapshot()["state"] != phase:
        raise AcquisitionError("E_PHASE")


def _locked_row(row, inventory, parent, transport, phase):
    if (type(inventory) is not Inventory or inventory.kind != "synthetic-fixture"
            or type(transport) is not FixtureTransport):
        raise AcquisitionError("E_LIVE_DISABLED")
    if parent.bindings["inventory_sha"] != inventory.fingerprint:
        raise AcquisitionError("E_BINDING")
    digest = inventory.bind(row)
    encoded = inventory._rows[digest]
    if len(encoded) > _MAX_RECORD // 2:
        raise AcquisitionError("E_FIXTURE_MEMORY")
    item = json.loads(encoded)  # Sealed snapshot; callers cannot mutate this row.
    host = item["hostname"]
    if host not in HOSTS[parent.limits.stage] or item["size_bytes"] > _MAX_BODY:
        raise AcquisitionError("E_BOUND")
    if any(ord(char) < 33 or ord(char) > 126 for char in item["url"]):
        raise AcquisitionError("E_HTTP")
    _check_phase(parent, phase)
    transport.check_memory(parent.limits.memory_bytes)
    return item


class _Metered:
    def __init__(self, stream, parent):
        self.stream = stream
        self.parent = parent
        self.digest = hashlib.sha256()
        self.size = 0
        self.eof = False

    def read(self, size):
        if type(size) is not int or not 0 < size <= _CHUNK:
            raise AcquisitionError("E_STREAM")
        chunk = io.BytesIO.read(self.stream, size)
        self.parent.account("down", len(chunk))
        self.digest.update(chunk)
        self.size += len(chunk)
        self.eof = not chunk
        return chunk

    def verify(self, row):
        # retain() may have found a previously imported object and skipped reads.
        # Require evidence that THIS stream was consumed, including its EOF.
        if not self.eof or self.size != row["size_bytes"] or self.digest.hexdigest() != row["sha256"]:
            raise AcquisitionError("E_BODY")


@contextmanager
def _transfer(row, parent, transport):
    """Charge simulated plain HTTP framing and actual body reads, never TLS wire observations."""
    parent.connect()
    response = None
    try:
        path = urlsplit(row["url"]).path
        request = f"GET {path} HTTP/1.1\r\nHost: {row['hostname']}\r\n\r\n"
        parent.account("up", len(request.encode("ascii")))
        response = transport.open(row["url"])
        parent.account("down", _response_header_size(response, row))
        yield _Metered(response.stream, parent)
    finally:
        try:
            if response is not None and type(response.stream) is io.BytesIO:
                io.BytesIO.close(response.stream)
        finally:
            parent.release()


def _record(store, row, parent):
    return _json(dict(format=1, scope="synthetic-fixture", operation="acquisition",
                      row=row, inventory_sha=store.inventory.fingerprint,
                      source_sha=parent.bindings["source_sha"], ca_sha=parent.bindings["ca_sha"]))


def _read_record(directory, name, expected):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=directory)
    except FileNotFoundError:
        return False
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o400
                or before.st_size != len(expected)):
            raise AcquisitionError("E_RECORD")
        if os.read(fd, _MAX_RECORD + 1) != expected or _identity(before) != _identity(os.fstat(fd)):
            raise AcquisitionError("E_RECORD")
        return True
    finally:
        os.close(fd)


def _publish_record(directory, name, data):
    temporary = ".acquiring-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temporary, flags, 0o600, dir_fd=directory)
    try:
        try:
            if os.write(fd, data) != len(data):
                raise AcquisitionError("E_RECORD")
            os.fchmod(fd, 0o400)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    finally:
        os.unlink(temporary, dir_fd=directory)
    os.fsync(directory)
    if not _read_record(directory, name, data):
        raise AcquisitionError("E_RECORD")


def _acquisition_state(store, row, parent, *, publish=False):
    """Use the retention engine's anchored FDs and store-wide process/thread lock."""
    digest = row["sha256"]
    name = "acquired-" + digest + ".json"
    expected = _record(store, row, parent)
    with store._locked():
        ledger = store._load()
        state = ledger["entries"][digest]["state"]
        exists = _read_record(store._root, name, expected)
        if state == "planned" and not exists and not publish:
            return False
        if state != _VERIFIED or exists == publish:
            raise AcquisitionError("E_RECORD")
        store._revalidate(digest, ledger)
        _check_phase(parent, "acquisition")
        if publish:
            _publish_record(store._root, name, expected)
        return True


def acquire_fixture(row, store, parent, transport):
    """Return acquisition-only evidence after exact immutable record and CAS readback."""
    try:
        item = _locked_row(row, store.inventory, parent, transport, "acquisition")
        reused = _acquisition_state(store, item, parent)
        if not reused:
            parent.reserve_disk(item["size_bytes"] + len(_record(store, item, parent)))
            with _transfer(item, parent, transport) as stream:
                store.retain(item, stream)
                stream.verify(item)
            _acquisition_state(store, item, parent, publish=True)
        return AcquisitionReceipt(
            "synthetic-fixture", item["sha256"], item["url"], item["name"], item["version"],
            item["size_bytes"], parent.bindings["source_sha"], store.inventory.fingerprint,
            parent.bindings["ca_sha"], reused)
    except Exception:
        parent.fail()
        raise AcquisitionError("E_ACQUISITION") from None


@dataclass(frozen=True, slots=True)
class InstallTransfer:
    """Verified second-transfer bytes for the synthetic installation fixture."""
    digest: str
    body: bytes
    original_url: str


def observe_install_transfer_fixture(row, parent, transport, *, inventory, capture_body=False):
    """Hash a distinct bounded transfer and optionally preserve the bytes just read."""
    try:
        if type(capture_body) is not bool:
            raise AcquisitionError("E_FIXTURE_RESPONSE")
        item = _locked_row(row, inventory, parent, transport, "installation")
        captured = io.BytesIO() if capture_body else None
        with _transfer(item, parent, transport) as stream:
            while stream.size <= item["size_bytes"]:
                chunk = stream.read(min(_CHUNK, item["size_bytes"] - stream.size + 1))
                if not chunk:
                    break
                if captured is not None and stream.size <= item["size_bytes"]:
                    captured.write(chunk)
            stream.verify(item)
        observed_digest = stream.digest.hexdigest()
        if captured is not None:
            return InstallTransfer(observed_digest, captured.getvalue(), item["url"])
        return observed_digest
    except Exception:
        parent.fail()
        raise AcquisitionError("E_INSTALL_TRANSFER") from None
