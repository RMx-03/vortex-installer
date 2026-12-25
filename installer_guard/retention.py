"""POSIX, stdlib-only body retention. No networking, installation or receipt APIs.

The caller owns acquisition, deadlines and cancellation and must supply a complete
binary stream or a complete candidate for import_file. The retained transfer
is independent of the installer's original-HTTPS transfer. Opaque CONNECT
cannot recover installer TLS response bodies or prove installation receipts.
A fixture inventory is intentionally distinct from the sealed approved inventory.
The trusted owner/kernel must protect ancestors from replacement and enforce the
aggregate workspace quota. Directory FDs anchor all mutations inside the store.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import threading
from types import MappingProxyType
from urllib.parse import unquote, urlsplit

# This inventory seal binds planning metadata to the committed Linux lock.
# It carries no installer or transport execution approval.
APPROVED_INVENTORY_SHA256 = "d3035a69baf4852b4d641a84415255b6fa034a4872c7fbd7fcdd15899977189a"
SOURCE = "85cbe8f9bfc192792c97bc6b4669c7b106b47212"
_PROFILE = "t4-fp16"
_KNOWN_DOWNLOAD_BYTES = 3626661706
_FIELDS = {"name", "version", "url", "sha256", "requires", "hostname", "filename",
           "classification", "size_bytes", "size_source", "redirect", "metadata_sha256", "yanked"}
_STATES = {"planned", "in-progress", "failed", "downloaded-hash-verified", "retained-readback-verified"}
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_CHUNK = 65536
_MAX_LEDGER = 131072
_MAX_INVENTORY = 262144

class RetentionError(Exception):
    """Only bounded non-sensitive codes are public; causes are suppressed."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)

def _fail(code):
    raise RetentionError(code) from None

def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

def _decode(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result: _fail("ledger_corrupt")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)

def _safe_parts(path):
    text = os.fspath(path)
    if not isinstance(text, str) or not text.startswith("/") or "\x00" in text:
        _fail("unsafe_path")
    parts = text.split("/")[1:]
    if not parts or any(p in ("", ".", "..") for p in parts): _fail("unsafe_path")
    return parts

def _parent(path):
    parts = _safe_parts(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for item in parts[:-1]:
            child = os.open(item, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        _fail("unsafe_path")

def _check_dir(fd):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        _fail("unsafe_directory")

def _check_file(fd):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
        _fail("unsafe_file")
    return info

def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)

class Inventory:
    """Sealed normalized rows: exact equality of every field binds candidates."""
    __slots__ = ("_rows", "_kind", "_fingerprint", "_source_sha", "_profile")

    def __init__(self, *args, **kwargs):
        raise TypeError("use_inventory_factory")

    @property
    def kind(self):
        return self._kind

    @property
    def fingerprint(self):
        return self._fingerprint

    @property
    def source_sha(self):
        """Committed public source for the sealed inventory, or None for a fixture."""
        return self._source_sha

    @property
    def profile(self):
        """Linux lock profile for the sealed inventory, or None for a fixture."""
        return self._profile

    @classmethod
    def _build(cls, rows, kind, *, source_sha=None, profile=None):
        if not isinstance(rows, list) or not rows or len(rows) > 43: _fail("inventory_invalid")
        sealed = {}
        for row in rows:
            torch = (kind == "approved-43" and isinstance(row,dict) and
                     row.get("name") == "torch" and row.get("hostname") == "download-r2.pytorch.org")
            fields = _FIELDS - {"metadata_sha256", "yanked"} if torch else _FIELDS
            if not isinstance(row, dict) or set(row) != fields: _fail("inventory_invalid")
            if any(not isinstance(row[k], str) or not row[k] or len(row[k]) > 4096 for k in fields - {"requires", "size_bytes", "yanked"}):
                _fail("inventory_invalid")
            if not _HEX.fullmatch(row["sha256"]) or (not torch and not _HEX.fullmatch(row["metadata_sha256"])): _fail("inventory_invalid")
            if type(row["size_bytes"]) is not int or not 0 < row["size_bytes"] <= 5*1024**3: _fail("inventory_invalid")
            if (not torch and row["yanked"] is not False) or not isinstance(row["requires"], list) or any(not isinstance(x,str) or len(x)>256 for x in row["requires"]):
                _fail("inventory_invalid")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+%\-]*\.whl", row["filename"]): _fail("inventory_invalid")
            try:
                url = urlsplit(row["url"])
                if (url.scheme != "https" or url.hostname != row["hostname"] or
                    row["hostname"] not in {"files.pythonhosted.org", "download-r2.pytorch.org"} or
                    url.netloc != row["hostname"] or url.query or url.fragment or
                    unquote(url.path.rsplit("/",1)[-1]) != unquote(row["filename"])): _fail("inventory_invalid")
            except ValueError: _fail("inventory_invalid")
            digest = row["sha256"]
            if digest in sealed: _fail("inventory_invalid")
            sealed[digest] = _json(row)
        binding = {"kind": kind, "rows": {digest: row.decode("ascii") for digest, row in sealed.items()}}
        if source_sha is not None:
            binding.update(source=source_sha, profile=profile)
        result = object.__new__(cls)
        result._rows = MappingProxyType(sealed)
        result._kind = kind
        result._source_sha = source_sha
        result._profile = profile
        result._fingerprint = hashlib.sha256(_json(binding)).hexdigest()
        return result

    @classmethod
    def fixture(cls, rows):
        """Only for synthetic bodies; never confers approval on actual wheel bytes."""
        return cls._build(rows, "synthetic-fixture")

    @classmethod
    def load_approved(cls, path):
        """Read the exact frozen lock inventory for retention planning."""
        try:
            path = os.fspath(path)
            if not isinstance(path, str):
                _fail("inventory_unapproved")
            if not os.path.isabs(path):
                path = os.path.join(os.getcwd(), path)
            parent, name = _parent(path)
            try:
                candidate = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if not stat.S_ISREG(candidate.st_mode) or not 0 < candidate.st_size <= _MAX_INVENTORY:
                    _fail("inventory_unapproved")

                def open_candidate(leaf, flags):
                    return os.open(leaf, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)

                with open(name, "rb", opener=open_candidate) as source:
                    before = os.fstat(source.fileno())
                    if not stat.S_ISREG(before.st_mode) or _identity(before) != _identity(candidate):
                        _fail("inventory_unapproved")
                    data = source.read(_MAX_INVENTORY + 1)
                    if len(data) != before.st_size or _identity(os.fstat(source.fileno())) != _identity(before):
                        _fail("inventory_unapproved")
            finally:
                os.close(parent)
        except Exception:
            _fail("inventory_unapproved")

        try:
            if hashlib.sha256(data).hexdigest() != APPROVED_INVENTORY_SHA256:
                _fail("inventory_unapproved")
            doc = _decode(data)
            if (set(doc) != {"source","profile","packages","known_download_bytes","missing_sizes","packages_downloaded"} or
                doc["source"] != SOURCE or doc["profile"] != _PROFILE or len(doc["packages"]) != 43 or
                doc["known_download_bytes"] != _KNOWN_DOWNLOAD_BYTES or doc["missing_sizes"] != [] or
                doc["packages_downloaded"] != 0):
                _fail("inventory_unapproved")
            inventory = cls._build(doc["packages"], "approved-43", source_sha=SOURCE, profile=_PROFILE)
            if sum(row["size_bytes"] for row in doc["packages"]) != _KNOWN_DOWNLOAD_BYTES:
                _fail("inventory_unapproved")
            return inventory
        except RetentionError: raise
        except Exception: _fail("inventory_unapproved")

    def bind(self, row):
        try:
            digest = row["sha256"]
            if _json(row) != self._rows[digest]: _fail("inventory_mismatch")
            return digest
        except RetentionError: raise
        except Exception: _fail("inventory_mismatch")

    def size(self, digest):
        return json.loads(self._rows[digest])["size_bytes"]

class RetentionStore:
    """Fail-closed store. Failed/crashed attempts require a new reviewed workspace.

    Store-wide nonblocking flock serializes processes; a thread lock also prevents
    duplicated use of one open instance. A duplicate verified body is rehashed.
    No resume, repair, ledger reset, installed or receipt transition is provided.
    """
    def __init__(self, root, inventory):
        self._fds = []
        self._thread = threading.Lock()
        self.inventory = inventory
        self.root = os.fspath(root)
        if type(inventory) is not Inventory: _fail("inventory_invalid")
        try:
            parent, name = _parent(root)
            try:
                try: os.mkdir(name, 0o700, dir_fd=parent); os.fsync(parent)
                except FileExistsError: pass
                try: self._root = os.open(name, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC, dir_fd=parent)
                except OSError: _fail("unsafe_path")
            finally: os.close(parent)
            self._fds.append(self._root)
            _check_dir(self._root)
            try: os.mkdir("objects", 0o700, dir_fd=self._root); os.fsync(self._root)
            except FileExistsError: pass
            self._objects = os.open("objects", os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC, dir_fd=self._root)
            self._fds.append(self._objects)
            _check_dir(self._objects)
            self._lockfd = os.open("lock", os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK, 0o600, dir_fd=self._root)
            self._fds.append(self._lockfd)
            _check_file(self._lockfd)
            os.fsync(self._root)
            with self._locked(): self._load(create=True)
        except RetentionError:
            self.close(); raise
        except Exception:
            self.close(); _fail("unsafe_path")

    def close(self):
        while self._fds:
            os.close(self._fds.pop())

    def __enter__(self): return self
    def __exit__(self, *args): self.close()

    @contextmanager
    def _locked(self):
        if not self._fds: _fail("store_closed")
        if not self._thread.acquire(blocking=False): _fail("store_busy")
        held = False
        try:
            try: fcntl.flock(self._lockfd, fcntl.LOCK_EX|fcntl.LOCK_NB); held = True
            except BlockingIOError: _fail("store_busy")
            _check_dir(self._root); _check_dir(self._objects); _check_file(self._lockfd)
            yield
        finally:
            if held: fcntl.flock(self._lockfd, fcntl.LOCK_UN)
            self._thread.release()

    def _load(self, create=False):
        try:
            try: fd = os.open("ledger.json", os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK, dir_fd=self._root)
            except FileNotFoundError:
                if not create: _fail("ledger_missing")
                # Existing bodies/temps with no ledger must never become a fresh run.
                if os.listdir(self._objects): _fail("ledger_missing")
                ledger = {"version":1,"inventory":self.inventory.fingerprint,"kind":self.inventory.kind,
                          "entries":{d:{"state":"planned","code":"ok"} for d in self.inventory._rows}}
                self._save(ledger)
                return ledger
            try:
                _check_file(fd)
                data = os.read(fd, _MAX_LEDGER+1)
                if len(data)>_MAX_LEDGER: _fail("ledger_corrupt")
            finally: os.close(fd)
            envelope = _decode(data)
            if set(envelope) != {"payload","sha256"} or hashlib.sha256(_json(envelope["payload"])).hexdigest() != envelope["sha256"]:
                _fail("ledger_corrupt")
            ledger = envelope["payload"]
            if (set(ledger) != {"version","inventory","kind","entries"} or ledger["version"] != 1 or
                ledger["inventory"] != self.inventory.fingerprint or ledger["kind"] != self.inventory.kind or
                set(ledger["entries"]) != set(self.inventory._rows)): _fail("ledger_corrupt")
            recovered = False
            for entry in ledger["entries"].values():
                if (not isinstance(entry,dict) or set(entry) != {"state","code"} or entry["state"] not in _STATES or
                    not isinstance(entry["code"],str) or not re.fullmatch(r"[a-z_]{1,40}",entry["code"])): _fail("ledger_corrupt")
                if entry["state"] in {"in-progress","downloaded-hash-verified"}:
                    entry.update(state="failed", code="recovery_required"); recovered = True
            if recovered: self._save(ledger)
            return ledger
        except RetentionError: raise
        except Exception: _fail("ledger_corrupt")

    def _save(self, ledger):
        name = ".ledger-"+secrets.token_hex(16)
        fd = None
        try:
            data = _json({"payload":ledger,"sha256":hashlib.sha256(_json(ledger)).hexdigest()})
            fd = os.open(name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600, dir_fd=self._root)
            _check_file(fd)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0: _fail("ledger_write_failed")
                view = view[written:]
            os.fsync(fd)
            os.close(fd); fd = None
            # Refuse unsafe previous ledger links before replacement.
            try:
                previous = os.open("ledger.json", os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK, dir_fd=self._root)
                try: _check_file(previous)
                finally: os.close(previous)
            except FileNotFoundError: pass
            os.replace(name,"ledger.json",src_dir_fd=self._root,dst_dir_fd=self._root)
            os.fsync(self._root)
        except Exception: _fail("ledger_write_failed")
        finally:
            if fd is not None: os.close(fd)
            try: os.unlink(name,dir_fd=self._root)
            except FileNotFoundError: pass
            except OSError: _fail("ledger_write_failed")

    def _readback(self, digest):
        try:
            fd = os.open(digest, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK, dir_fd=self._objects)
            try:
                before = _check_file(fd)
                h = hashlib.sha256(); size = 0
                while True:
                    chunk = os.read(fd,_CHUNK)
                    if not chunk: break
                    size += len(chunk)
                    if size>self.inventory.size(digest): _fail("readback_mismatch")
                    h.update(chunk)
                after = _check_file(fd)
                if _identity(before)!=_identity(after) or size!=self.inventory.size(digest) or h.hexdigest()!=digest:
                    _fail("readback_mismatch")
            finally: os.close(fd)
        except RetentionError: raise
        except Exception: _fail("readback_mismatch")

    def _revalidate(self, digest, ledger):
        try:
            self._readback(digest)
        except RetentionError as error:
            ledger["entries"][digest].update(state="failed", code=error.code)
            self._save(ledger)
            raise

    def state(self, row):
        digest = self.inventory.bind(row)
        with self._locked():
            ledger = self._load()
            entry = ledger["entries"][digest]
            if entry["state"] == "retained-readback-verified": self._revalidate(digest, ledger)
            return entry["state"]

    def retain(self, row, stream):
        digest = self.inventory.bind(row)
        with self._locked():
            ledger = self._load()
            entry = ledger["entries"][digest]
            if entry["state"] == "retained-readback-verified":
                self._revalidate(digest, ledger)
                return self.root+"/objects/"+digest
            if entry["state"] != "planned": _fail("retry_forbidden")
            entry.update(state="in-progress",code="ok")
            self._save(ledger)
            name = ".body-"+secrets.token_hex(16)
            fd = None
            try:
                fd = os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self._objects)
                _check_file(fd)
                h = hashlib.sha256(); size = 0
                while True:
                    try: chunk = stream.read(min(_CHUNK,self.inventory.size(digest)-size+1))
                    except Exception: _fail("source_failed")
                    if not isinstance(chunk, bytes): _fail("source_failed")
                    if not chunk: break
                    size += len(chunk)
                    if size>self.inventory.size(digest) or len(chunk)>_CHUNK: _fail("size_mismatch")
                    h.update(chunk)
                    view = memoryview(chunk)
                    while view:
                        written = os.write(fd,view)
                        if written<=0: _fail("storage_failed")
                        view=view[written:]
                if size!=self.inventory.size(digest): _fail("size_mismatch")
                if h.hexdigest()!=digest: _fail("digest_mismatch")
                _check_file(fd)
                os.fsync(fd); os.close(fd); fd=None
                entry.update(state="downloaded-hash-verified",code="ok"); self._save(ledger)
                try:
                    os.link(name,digest,src_dir_fd=self._objects,dst_dir_fd=self._objects,follow_symlinks=False)
                except FileExistsError: _fail("object_conflict")
                os.unlink(name,dir_fd=self._objects)
                os.fsync(self._objects)
                self._readback(digest)
                entry.update(state="retained-readback-verified",code="ok"); self._save(ledger)
                return self.root+"/objects/"+digest
            except BaseException as error:
                code = error.code if isinstance(error,RetentionError) else "storage_failed"
                entry.update(state="failed",code=code)
                self._save(ledger)
                if isinstance(error,(KeyboardInterrupt,SystemExit)): raise
                _fail(code)
            finally:
                if fd is not None: os.close(fd)
                try: os.unlink(name,dir_fd=self._objects)
                except FileNotFoundError: pass
                except OSError: _fail("storage_failed")

    def import_file(self,row,path):
        """Pin a caller-preserved owner0600 nlink1 regular file, then copy+verify.

        This provides no proof that the candidate came from a native installer.
        Do not infer installed state or native TLS/body provenance from this API.
        """
        self.inventory.bind(row)
        parent,name = _parent(path)
        try:
            try: fd = os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
            except OSError: _fail("unsafe_path")
        finally: os.close(parent)
        try:
            before = _check_file(fd)
            class Pinned:
                def read(inner, amount):
                    chunk = os.read(fd,amount)
                    if _identity(_check_file(fd)) != _identity(before): _fail("source_changed")
                    return chunk
            return self.retain(row,Pinned())
        finally: os.close(fd)



