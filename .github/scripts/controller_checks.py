"""Checks for the manual offline controller workflow. Synthetic data only.

Usage: controller_checks.py negatives|install|record|memory|tests|deadlines
Run with the pinned Python and -I -S -B, inside the scopes controller.yml creates.
"""
from collections import Counter
from importlib import metadata
from pathlib import Path
import base64
import configparser
import csv
import errno
import hashlib
import io
import json
import os
import platform
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

ROOT = Path("/srv/vortex-controller")
SOURCE = Path("/srv/vortex-installer")
GUARD = SOURCE / "installer_guard"
UV = ROOT / "tools/uv"
BASE = ROOT / "tools/python"
PYTHON = BASE / "bin/python3.11"
ACQUISITION = ROOT / "acquisition"
VENV = ROOT / "controller/venv"
SITE = VENV / "lib/python3.11/site-packages"
HOST_LIBRARIES = Path("/usr/lib/x86_64-linux-gnu")
PYTHON_SHA256 = "6145fea0259d56765987ab1c5a3bd82de22bacade83d34f356261376c4a5430e"
COVERAGE_SHA256 = "f4d53d34db67caea3abd219e5f69c8521bd49243dd068519f01dd4e3709b9bc7"
ENVIRONMENT = {"PATH": "/usr/bin", "HOME": "/tmp", "LANG": "C", "LC_ALL": "C", "TMPDIR": "/tmp"}
UV_FLAGS = ["--offline", "--no-config", "--no-python-downloads", "--no-cache"]
MIB = 1024 * 1024
CASES = Path("/tmp/cases")
FAILED = []


def stop_unless(condition, message):
    if not condition:
        sys.exit("STOP: " + message)


def check(condition, message):
    """Report a failed check and carry on, so that one run shows every problem."""
    if not condition:
        FAILED.append(message)
        print("FAIL:", message)
    return condition


def each(function, *arguments):
    """Run one group of checks. A crash counts as a failure and does not stop the others."""
    try:
        function(*arguments)
    except Exception as error:
        check(False, f"{function.__name__}: {error!r}")


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# Scope and network

def check_scope(memory, tasks):
    """Stop unless this process is confined as planned and has no way out."""
    stop_unless(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode, "wrong Python flags")
    stop_unless(os.geteuid() != 0, "running as root")
    stop_unless(dict(os.environ) == ENVIRONMENT, "unexpected environment variables")
    stop_unless(sys.executable == str(PYTHON) and digest(PYTHON) == PYTHON_SHA256, "wrong Python executable")
    stop_unless(not any("site-packages" in p or "dist-packages" in p for p in sys.path), "unexpected import path")

    group = Path("/proc/self/cgroup").read_text().strip().split("::", 1)[-1]
    stop_unless(Path(group).name.startswith("vortex-guard-"), "not in the expected scope")
    expected = {"memory.max": str(memory * MIB), "memory.swap.max": "0",
                "pids.max": str(tasks), "cpu.max": "100000 100000"}
    folder = Path("/sys/fs/cgroup") / group.lstrip("/")
    observed = {name: (folder / name).read_text().strip() for name in expected}
    stop_unless(observed == expected, f"scope limits differ: {observed}")

    stop_unless(len(Path("/proc/net/route").read_text().splitlines()) == 1, "an IPv4 route exists")
    ipv6 = Path("/proc/net/ipv6_route")
    routes = ipv6.read_text().splitlines() if ipv6.exists() else []
    stop_unless(all(line.split()[-1] == "lo" for line in routes), "an IPv6 route exists")
    # 192.0.2.1 is reserved for documentation, so nothing real is ever contacted.
    with socket.socket() as probe:
        probe.settimeout(2)
        code = probe.connect_ex(("192.0.2.1", 443))
    stop_unless(code == errno.ENETUNREACH, f"outside connection gave errno {code}")
    # An empty folder hides the host's OpenSSL settings and trusted certificates.
    stop_unless(not any(Path("/etc/ssl").iterdir()), "/etc/ssl is not masked")
    print("scope", json.dumps(observed), "no route, outside connection unreachable")


# uv

def uv(arguments, cwd, environment=ENVIRONMENT, wrapper=()):
    done = subprocess.run([*wrapper, str(UV), *UV_FLAGS, *map(str, arguments)], cwd=cwd, env=environment,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    # uv may wrap or decorate messages, so compare them with single spaces.
    return done.returncode, re.sub(r"[^\x21-\x7e]+", " ", done.stdout.decode(errors="replace"))


def create_and_install(venv, requirements, cwd, *options):
    code, text = uv(["venv", "--no-project", "--python", PYTHON, venv], cwd, *options)
    if code == 0:
        code, more = uv(["pip", "install", "--python", venv / "bin/python", "--no-index", "--no-deps",
                         "--only-binary=:all:", "--require-hashes", "--requirements", requirements], cwd, *options)
        text += more
    return code, text


def install():
    check_scope(512, 64)
    code, text = uv(["--version"], ACQUISITION)
    stop_unless(code == 0 and text.startswith("uv 0.13.11 "), f"unexpected uv version: {text}")
    code, text = create_and_install(VENV, GUARD / "controller-requirements.txt", ACQUISITION)
    print(text)
    stop_unless(code == 0, "the offline install failed")
    # A failure here skips every later step, so nothing is imported before its files are checked.
    each(check_venv)
    each(check_packages)


# Synthetic wheels

PROBE = "vortex_probe-1-py3-none-any.whl"
MODULE = b"VALUE = 1\n" * 40
INFO = "vortex_probe-1.dist-info/"


def central_record(fields, flags, mode, offset, comment):
    return struct.pack("<4s6H3L5H2L", b"PK\1\2", 0x314, 20, flags, fields["method"], 0, 33,
                       fields["crc"], fields["packed"], fields["size"], len(fields["name"]), 0,
                       len(comment), 0, 0, mode << 16, offset) + fields["name"] + comment


def archive(entries, base=0):
    """Write a ZIP by hand, so one header can disagree with the others.

    An entry may override fields in its "tail" (data descriptor) or "central" record.
    "central": None leaves the central record out.
    """
    body, directory, count = bytearray(), bytearray(), 0
    for entry in entries:
        data = entry["data"]
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = packer.compress(data) + packer.flush()
        true = {"name": entry["name"].encode(), "method": 8, "crc": zlib.crc32(data),
                "packed": len(packed), "size": len(data)}
        streamed = entry.get("streamed", False)
        flags = 8 if streamed else 0
        local = {**true, "crc": 0, "packed": 0, "size": 0} if streamed else true
        offset = base + len(body)
        body += struct.pack("<4s5H3L2H", b"PK\3\4", 20, flags, 8, 0, 33, local["crc"],
                            local["packed"], local["size"], len(true["name"]), 0) + true["name"] + packed
        if streamed:
            tail = {**true, **entry.get("tail", {})}
            body += struct.pack("<4s3L", b"PK\7\b", tail["crc"], tail["packed"], tail["size"])
        central = entry.get("central", {})
        if central is not None:
            directory += central_record({**true, **central}, flags, entry.get("mode", 0o100644),
                                        offset, entry.get("comment", b""))
            count += 1
    return bytes(body + directory + struct.pack("<4s4H2LH", b"PK\5\6", 0, 0, count, count,
                                                len(directory), base + len(body), 0))


def probe(extra=(), base=0, **module):
    """A small valid wheel. Keywords change only the entry for its module."""
    entries = [{"name": "vortex_probe.py", "data": MODULE, **module}, *extra,
               {"name": INFO + "METADATA", "data": b"Metadata-Version: 2.1\nName: vortex-probe\nVersion: 1\n"},
               {"name": INFO + "WHEEL", "data": b"Wheel-Version: 1.0\nGenerator: vortex-probe\n"
                                                b"Root-Is-Purelib: true\nTag: py3-none-any\n"}]
    rows = []
    for entry in entries:
        value = base64.urlsafe_b64encode(hashlib.sha256(entry["data"]).digest()).rstrip(b"=").decode()
        rows.append(f'{entry["name"]},sha256={value},{len(entry["data"])}\n')
    record = "".join(rows) + INFO + "RECORD,,\n"
    return archive([*entries, {"name": INFO + "RECORD", "data": record.encode()}], base)


def extra(name, data=b"VALUE = 2\n" * 40, **fields):
    return [{"name": name, "data": data, **fields}]


def rejected_wheels():
    hidden = {"name": b"vortex_hidden.py", "method": 8, "crc": 0, "packed": 0, "size": 0}
    first = probe()
    return {
        "descriptor checksum": (probe(streamed=True, tail={"crc": 1}), "Bad CRC (got"),
        "descriptor size": (probe(streamed=True, tail={"size": 1}), "Bad uncompressed size (got"),
        "descriptor compressed size": (probe(streamed=True, tail={"packed": 1}), "Bad compressed size (got"),
        # GHSA-vjvj-3m3f-fgmm
        "central compressed size": (probe(streamed=True, central={"packed": 1}),
                                    "ZIP file uses conflicting compressed sizes (got"),
        "central size": (probe(central={"size": 1}), "ZIP file uses conflicting uncompressed sizes for"),
        "central checksum": (probe(central={"crc": 1}), "ZIP file uses conflicting checksums for"),
        "central method": (probe(central={"method": 0}), "ZIP file uses conflicting compression methods for"),
        "central path": (probe(central={"name": b"vortex_other.py"}), "ZIP file uses conflicting paths for"),
        "central record missing": (probe(central=None),
                                   "a local file header without a corresponding central-directory record"),
        # GHSA-8qf3-x8v5-2pj8
        "duplicate entry": (probe(extra("vortex_probe.py")), "multiple entries with different contents for"),
        "second archive appended": (first + probe(base=len(first)),
                                    "trailing contents after the end-of-central-directory record"),
        # GHSA-pqhf-p39g-3x64
        "record hidden in a comment": (probe(comment=central_record(hidden, 0, 0o100644, 0, b"")),
                                       "a comment that appears to be an embedded ZIP file"),
        "control character in a name": (probe(extra("vortex_\1probe.py")),
                                        "Archive contains unacceptable filename:"),
        # GHSA-4gg8-gxpx-9rph. The three levels lead out of the venv's bin folder.
        "script outside the venv": (
            probe(extra(INFO + "entry_points.txt",
                        b"[console_scripts]\n../../../vortex_escape = vortex_probe:main\n")),
            "Script path must resolve to a file within the scripts directory"),
    }


def attempt(name, data, sha256=None, *options):
    """Try the approved commands on one wheel in a fresh folder and venv."""
    case = CASES / name.replace(" ", "-")
    (case / "controller-wheels").mkdir(parents=True)
    (case / "controller-wheels" / PROBE).write_bytes(data)
    requirements = case / "requirements.txt"
    requirements.write_text("--no-index\n--only-binary=:all:\n--require-hashes\n"
                            f"./controller-wheels/{PROBE} --hash=sha256:"
                            f"{sha256 or hashlib.sha256(data).hexdigest()}\n")
    code, text = create_and_install(case / "venv", requirements, case, *options)
    # Every escape path used here leads into /tmp.
    escaped = [str(p) for p in Path("/tmp").rglob("*") if "vortex_escape" in p.name]
    stop_unless(not escaped, f"{name}: a file escaped to {escaped}")
    return case / "venv", code, text


def reject(name, data, reason, *options):
    venv, code, text = attempt(name, data, *options)
    refused = check(code in (1, 2) and reason in text, f"{name}: expected '{reason}', got exit {code}: {text}")
    # uv checks script names after it has copied the module, so that case leaves files.
    clean = check(name == "script outside the venv" or not any("vortex" in p.name for p in venv.rglob("*")),
                  f"{name}: files were installed")
    if refused and clean:
        print("REJECTED", name, "|", reason)


def accept(name, data, result, *options):
    venv, code, text = attempt(name, data, None, *options)
    if not check(code == 0, f"{name}: valid content was refused: {text}"):
        return text
    site = venv / "lib/python3.11/site-packages"
    # Only the mode cases install this file. It must be an ordinary file with safe permissions.
    modes = [p.lstat().st_mode for p in site.glob("vortex_mode.py")]
    if check((site / "vortex_probe.py").read_bytes() == MODULE
             and [p.name for p in site.glob("*.dist-info")] == [INFO.rstrip("/")]
             and bool(modes) == name.endswith("mode")
             and all(stat.S_ISREG(mode) and not mode & 0o7022 for mode in modes), f"{name}: wrong installed files"):
        print(result, name)
    return text


def negatives():
    check_scope(512, 64)
    each(accept, "control", probe(), "INSTALLED")
    each(accept, "streamed control", probe(streamed=True), "INSTALLED")
    wheels = rejected_wheels()
    for name, (data, reason) in wheels.items():
        each(reject, name, data, reason)
    each(reject, "wrong hash", probe(), "Hash mismatch for", hashlib.sha256(b"").hexdigest())

    # uv does not refuse these wheels. It drops the unsafe part and installs the rest.
    for name, member, mode in (("parent path", "../vortex_escape.py", 0o100644),
                               ("nested parent path", "a/../../vortex_escape.py", 0o100644),
                               ("absolute path", "/tmp/vortex_escape.py", 0o100644),
                               ("symlink mode", "vortex_mode.py", 0o120777),
                               ("setuid and world-writable mode", "vortex_mode.py", 0o106777)):
        each(accept, name, probe(extra(member, b"/etc/passwd", mode=mode)), "CONTAINED, NOT REJECTED")

    each(hostile_environment)

    # uv obeys both settings by design. Only the empty environment in the wrapper removes them.
    settings = CASES / "outer.toml"
    settings.write_text("not valid toml [")
    each(reject, "settings outside the wrapper", *wheels["central compressed size"], None,
         {**ENVIRONMENT, "UV_CONFIG_FILE": str(settings), "UV_INSECURE_NO_ZIP_VALIDATION": "1"},
         ["/usr/bin/env", "-i", *(f"{key}={value}" for key, value in ENVIRONMENT.items())])


def hostile_environment():
    """uv must ignore injected settings and credentials that its flags should disable."""
    case = CASES / "hostile"
    home = CASES / "hostile-home"
    secret = "synthetic-secret-3f9c"
    (home / ".config/uv").mkdir(parents=True)
    (home / "planted").mkdir()
    case.mkdir()
    for config in (home / ".config/uv/uv.toml", case / "uv.toml"):
        config.write_text("not valid toml [")
    (home / ".netrc").write_text(f"machine 127.0.0.1 login probe password {secret}\n")
    (home / ".netrc").chmod(0o600)
    (home / "planted/sitecustomize.py").write_text(f"open({str(home / 'ran')!r}, 'w').close()\n")
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.setblocking(False)
        address = f"http://probe:{secret}@127.0.0.1:{listener.getsockname()[1]}"
        hostile = {**ENVIRONMENT, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
                   "NETRC": str(home / ".netrc"), "PYTHONPATH": str(home / "planted"),
                   "UV_PYTHON": "/nonexistent/python", "UV_CACHE_DIR": str(home / "cache")}
        hostile.update({name: address + "/simple" for name in ("UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "PIP_INDEX_URL")})
        hostile.update({name: address for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")})
        text = accept("hostile", probe(), "IGNORED injected settings and credentials:", hostile)
        try:
            listener.accept()
        except BlockingIOError:
            pass
        else:
            check(False, "uv connected to an injected index or proxy")
    check(not (home / "ran").exists(), "a planted Python start-up file ran")
    check(not (home / "cache").exists(), "uv used an injected cache folder")
    check(secret not in text, "uv printed an injected credential")
    check(not any(secret.encode() in p.read_bytes() for p in (case / "venv").rglob("*")
                  if p.is_file() and not p.is_symlink()), "an injected credential was installed")


# Installed controller

def mapped_libraries():
    """Print every file mapped as code, and check that each one is expected."""
    allowed = {"libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "libutil.so.1",
               "librt.so.1", "libgcc_s.so.1", "ld-linux-x86-64.so.2"}
    lines = [line.split(None, 5) for line in Path("/proc/self/maps").read_text().splitlines()]
    for path in sorted({Path(f[5]) for f in lines if len(f) == 6 and f[5].startswith("/") and "x" in f[1]}):
        print("native", path, digest(path))
        if path != PYTHON and not path.is_relative_to(SITE):
            info = path.stat()
            check(path.parent == HOST_LIBRARIES and path.name in allowed, f"unexpected native library {path}")
            check(info.st_uid == 0 and not info.st_mode & 0o022, f"unsafe native library {path}")


def check_package(package, expected):
    """Compare installed files with the verified wheel, then check RECORD and the receipt."""
    name, version = package["name"], package["version"]
    wheel = ACQUISITION / "controller-wheels" / package["filename"]
    check(digest(wheel) == package["sha256"], f"{name}: the wheel changed")
    info = f"{name}-{version}.dist-info/"
    with zipfile.ZipFile(wheel) as source:
        members = {m.filename: source.read(m) for m in source.infolist() if not m.is_dir()}

    scripts = configparser.ConfigParser(delimiters=("=",), interpolation=None)
    scripts.optionxform = str
    scripts.read_string(members.get(info + "entry_points.txt", b"").decode())
    # uv adds these to every install. The cache note depends on how it read the wheel.
    files = set(members) | {info + item for item in ("INSTALLER", "REQUESTED", "direct_url.json")}
    if (SITE / info / "uv_cache.json").exists():
        files.add(info + "uv_cache.json")
    expected |= files
    if scripts.has_section("console_scripts"):
        files |= {"../../../bin/" + script for script in scripts["console_scripts"]}

    check(not any(".data/" in member or member.endswith(".pth") for member in members), f"{name}: unexpected member")
    for member, data in members.items():
        check(member == info + "RECORD" or (SITE / member).read_bytes() == data, f"{name}: {member} differs")

    rows = list(csv.reader(io.StringIO((SITE / info / "RECORD").read_text())))
    listed = {row[0] for row in rows}
    check(len(rows) == len(files) and listed == files, f"{name}: RECORD differs in {sorted(listed ^ files)}")
    for path, value, size in rows:
        if path == info + "RECORD":
            continue
        data = (SITE / path).read_bytes()
        measured = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        check(value == "sha256=" + measured and size == str(len(data)), f"{name}: wrong RECORD row for {path}")

    receipt = json.loads((SITE / info / "direct_url.json").read_text())
    # The receipt has no hash. The byte comparison above is what ties it to the wheel.
    print("package", name, version, "RECORD rows", len(rows), "receipt", json.dumps(receipt))
    check(receipt["url"] == wheel.as_uri(), f"{name}: wrong receipt address")
    check((SITE / info / "INSTALLER").read_text().strip() == "uv", f"{name}: wrong installer")


def check_packages():
    packages = json.loads((GUARD / "controller-lock.json").read_text())["packages"]
    expected = set()
    for package in packages:
        each(check_package, package, expected)
    present = {str(p.relative_to(SITE)) for p in SITE.rglob("*") if p.is_symlink() or not p.is_dir()}
    check(present == expected, f"extra or missing files: {sorted(present ^ expected)}")
    found = {d.metadata["Name"]: d.version for d in metadata.distributions(path=[str(SITE)])}
    check(found == {p["name"]: p["version"] for p in packages} and len(packages) == 3, f"wrong packages: {found}")


def check_venv():
    config = dict(re.split(r"\s*=\s*", line, maxsplit=1) for line in (VENV / "pyvenv.cfg").read_text().splitlines())
    print("venv", json.dumps(config))
    check(config.get("include-system-site-packages") == "false" and "seed" not in config, "wrong venv settings")
    check(config.get("home") == str(PYTHON.parent) and (VENV / "bin/python").resolve() == PYTHON, "wrong venv Python")


def check_openssl_paths(binary):
    """Built-in settings and module folders must be missing or empty in this scope."""
    data = binary.read_bytes()
    for key in (b"OPENSSLDIR", b"MODULESDIR", b"ENGINESDIR"):
        found = {value.decode() for value in re.findall(key + rb': "([^"\0]+)"', data)}
        # OpenSSL 4 has no engines, so only that folder may be absent from the binary.
        check(found or key == b"ENGINESDIR", f"{binary.name}: no built-in {key.decode()} found")
        for folder in map(Path, found):
            check(not folder.exists() or not any(folder.iterdir()), f"{binary.name}: {folder} has files")
            print("openssl", binary.name, key.decode(), folder, "empty" if folder.exists() else "missing")


def check_imports():
    sys.path.append(str(SITE))
    import ssl
    import cffi
    import pycparser
    from cryptography import x509
    from cryptography.hazmat.backends.openssl import backend
    print("openssl", ssl.OPENSSL_VERSION, "|", backend.openssl_version_text())
    check(ssl.OPENSSL_VERSION.startswith("OpenSSL 3.5.9 "), "wrong OpenSSL in Python")
    check(backend.openssl_version_text().startswith("OpenSSL 4.1.1 "), "wrong OpenSSL in cryptography")
    check(ssl.create_default_context().cert_store_stats()["x509"] == 0, "trusted certificates were loaded")


def check_modules():
    count = Counter()
    for name, module in sorted(sys.modules.items()):
        path = getattr(module, "__file__", None)
        if name == "__main__":
            continue
        if path:
            source = next((root for root in (BASE / "lib/python3.11", SITE) if Path(path).is_relative_to(root)), None)
            check(source, f"module {name} came from {path}")
            count[str(source)] += 1
        elif getattr(getattr(module, "__spec__", None), "origin", None) in ("built-in", "frozen"):
            count["built into Python"] += 1
        else:
            print("module created in memory:", name)
    print("modules", json.dumps(count))


def record():
    check_scope(256, 32)
    print("python", sys.version, "|", platform.machine(), *platform.libc_ver(), PYTHON_SHA256)
    check(sys.version_info[:3] == (3, 11, 18) and sys.implementation.name == "cpython", "wrong Python version")
    each(check_imports)
    each(check_openssl_paths, PYTHON)
    each(check_openssl_paths, SITE / "cryptography/hazmat/bindings/_rust.abi3.so")
    each(check_modules)
    each(mapped_libraries)


# Tests

def use_sources():
    check_scope(256, 32)
    sys.path += [str(SITE), str(SOURCE), str(GUARD), str(GUARD / "tests")]


def memory():
    """Measure the address space the stage tests' child needs. This is not a test result."""
    use_sources()
    from installer_guard import stage_runner
    body = b"synthetic fixture"
    row = {"name": "pip", "version": "26.3", "sha256": hashlib.sha256(body).hexdigest(), "size_bytes": len(body)}
    payload = {"scope": "synthetic-fixture", "launch_token": "0" * 64, "receipt_mode": "full",
               "material": [{"row": row, "url": "https://files.pythonhosted.org/fixture/pip-26.3-py3-none-any.whl",
                             "body": base64.b64encode(body).decode()}]}
    # The tests use 32 MiB. The larger values only show what the child would need.
    for limit in range(32, 65, 4):
        with tempfile.TemporaryDirectory(prefix="vortex-guard-") as folder:
            try:
                stage_runner.run_process_fixture("pass", 3, memory_bytes=limit * MIB,
                                                 workspace=Path(folder), payload=payload)
            except ValueError as error:
                print(f"MEASUREMENT: the stage child did not finish with {limit} MiB: {error}")
            else:
                print(f"MEASUREMENT: the stage child finished with {limit} MiB")
                return
    print("MEASUREMENT: no value up to 64 MiB was enough, so memory may not be the cause")


def run(suite, total):
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    summary = {"total": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
               "skips": len(result.skipped), "expected_failures": len(result.expectedFailures),
               "unexpected_successes": len(result.unexpectedSuccesses)}
    print(json.dumps(summary))
    check(summary == {**dict.fromkeys(summary, 0), "total": total},
          f"expected exactly {total} passing tests with no skips")


def tests():
    use_sources()
    coverage = SOURCE / "inventories/coverage-manifest.json"
    stop_unless(digest(coverage) == COVERAGE_SHA256, "the coverage manifest changed")
    want = [row["name"] for row in json.loads(coverage.read_text())]
    stop_unless(len(want) == len(set(want)) == 145, "the coverage manifest does not name 145 tests")
    loader = unittest.TestLoader()
    suite = loader.discover(str(GUARD / "tests"), pattern="test_*.py")

    def members(node):
        for item in node:
            if isinstance(item, unittest.TestSuite):
                yield from members(item)
            else:
                yield item.id()
    stop_unless(not loader.errors and sorted(members(suite)) == sorted(want), f"wrong tests found: {loader.errors}")

    # Count which programs the tests start, because some children use the system Python 3.14.
    started = Counter()

    def watch(event, arguments):
        if event == "subprocess.Popen":
            command = list(map(str, arguments[1]))
            started[command[command.index("--") + 1] if "--" in command else command[0]] += 1
    sys.addaudithook(watch)

    run(suite, 145)
    print("children", json.dumps(started))
    each(mapped_libraries)


def deadlines():
    names = ["test_relay.Transport.test_stage_deadline_closes_listener_and_socket",
             "test_relay.Transport.test_expired_admission_denied_before_cleanup_dispatch",
             "test_stage_runner.ParentBudgetTests.test_expired_parent_connect_and_debit_are_terminal"]
    use_sources()
    loader = unittest.TestLoader()
    suite = unittest.TestSuite(loader.loadTestsFromNames(names) for _ in range(10))
    stop_unless(not loader.errors, f"wrong tests found: {loader.errors}")
    run(suite, 30)


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    {"negatives": negatives, "install": install, "record": record, "memory": memory,
     "tests": tests, "deadlines": deadlines}[sys.argv[1]]()
    if FAILED:
        sys.exit(f"FAIL: {len(FAILED)} checks failed. Each one is listed above.")
