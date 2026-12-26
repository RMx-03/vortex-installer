"""Fetch and check 20 historical certificates that are used only to test rejection.

Usage: certificates.py prepare|self-check|download|verify|finish
certificates.yml runs these in order. self-check and verify run without a network.
Never trust or install any of these certificates.
"""
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import threading
import time

SOURCE = Path("/srv/vortex-installer")
WORK = Path("/srv/vortex-certificates")
SET = WORK / "set"
REPORT = SET / "report.json"
CHECK_RESULTS = WORK / "checks.json"

# The approved limits.
MAIN, MICROSOFT, CRT = "main", "microsoft", "crt.sh"
HOSTS = {MAIN: "raw.githubusercontent.com", MICROSOFT: "raw.githubusercontent.com", CRT: "crt.sh"}
CAP = {MAIN: 8192, MICROSOFT: 32768, CRT: 8192}
MOST_REQUESTS = {MAIN: 40, MICROSOFT: 1, CRT: 12}
MOST_TRIES = {MAIN: 2, MICROSOFT: 1, CRT: 1}
TOTAL_REQUESTS = 53
TOTAL_BYTES = 458_752
REQUEST_SECONDS = 15
TOTAL_SECONDS = 20 * 60
PAUSE = 2
CRT_PAUSE = 20
SECOND_TRY_PAUSE = 60

CHECKS = ("hashes", "keys", "issuers", "incident")
CHROMIUM = "https://raw.githubusercontent.com/chromium/"
# curl codes: no address found, no connection, cut short, TLS connection failed,
# empty answer, send failed, receive failed.
LOST = {6, 7, 18, 35, 52, 55, 56}
BLOCK = re.compile(rb"^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----\r?$", re.M)


def stop_unless(condition, message):
    if not condition:
        sys.exit("STOP: " + message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_plan():
    return json.loads(Path(__file__).with_name("certificates.json").read_text())


def crt_url(row):
    return next((url for url in row["backups"] if url != MICROSOFT), None)


# Download. This part decodes and compares hashes. It never parses a certificate.

def ask(url, cap, seconds=REQUEST_SECONDS, scheme="https"):
    """Send one request. Return the HTTP status, curl's exit code and at most cap bytes.

    curl follows no redirect and repeats no request unless told to. --disable skips curlrc.
    The time limit covers the name lookup, the connection and the whole body.
    """
    command = ["/usr/bin/curl", "--disable", "--silent", "--proto", "=" + scheme, "--noproxy", "*", "--http1.1",
               "--max-time", str(seconds), "--max-filesize", str(cap),
               "--write-out", "%{stderr}%{http_code}", "--url", url]
    try:
        # The nearly empty environment holds no proxy setting and no credential.
        # One second more than curl, so that curl can report a 429 that then stalls.
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds + 1,
                              env={"PATH": "/usr/bin"})
    except subprocess.TimeoutExpired as error:
        return 0, 28, error.stdout or b""
    status = done.stderr[-3:]
    return int(status) if status.isdigit() else 0, done.returncode, done.stdout


def failure(status, code):
    """Say why an answer is unusable, and whether the rules allow a second try."""
    if status == 429:
        return "HTTP 429", False
    if code == 28:
        return "timeout", True
    if code in LOST:
        return f"connection lost, curl code {code}", True
    if 500 <= status <= 599:
        return f"HTTP {status}", True
    if code == 63:
        return "over the size cap", False
    if code or status != 200:
        return f"HTTP {status}, curl code {code}", False
    return None, False


def blocks(data):
    """Yield each PEM certificate block with its DER bytes."""
    for match in BLOCK.finditer(data):
        try:
            yield match[0], base64.b64decode(b"".join(match[1].split()), validate=True)
        except ValueError:
            continue


def only_certificate(data, text_above=False):
    """Return the DER bytes of a body that holds one certificate, or None. The caller compares the hash."""
    if b"-----BEGIN " not in data:
        return data
    found = list(blocks(data))
    if len(found) != 1 or data.count(b"-----BEGIN ") != 1:
        return None
    above, below = data.split(found[0][0])
    if below.strip() or (above.strip() and not text_above):
        return None
    return found[0][1]


class Run:
    """Send the approved requests one at a time, inside every limit."""

    def __init__(self, plan, ask, clock, sleep, keep, changed):
        self.rows, self.microsoft = plan["certificates"], plan["microsoft"]
        self.ask, self.clock, self.sleep, self.keep, self.changed = ask, clock, sleep, keep, changed
        self.kinds = {self.microsoft: MICROSOFT}
        self.kinds.update({row["main"]: MAIN for row in self.rows})
        self.kinds.update({crt_url(row): CRT for row in self.rows if crt_url(row)})
        self.requests, self.refused = [], []
        self.saved, self.stopped = {}, {}
        self.began = None
        self.ready = self.crt_ready = float("-inf")
        self.crt_failures = 0

    def send(self, url, name):
        """Send one request if every limit allows it. Return its record and body, or None."""
        stop_unless(url in self.kinds, "this address is not on the approved list")
        kind = self.kinds[url]
        if HOSTS[kind] in self.stopped:
            return None
        moment = self.clock()
        start = max(moment, self.ready, self.crt_ready if kind == CRT else moment)
        if self.began is None:
            self.began = start
        limits = {
            "requests in total": len(self.requests) < TOTAL_REQUESTS,
            "requests to this source": sum(r["kind"] == kind for r in self.requests) < MOST_REQUESTS[kind],
            "tries for this address": sum(r["url"] == url for r in self.requests) < MOST_TRIES[kind],
            "bytes in total": sum(r["cap"] for r in self.requests) + CAP[kind] <= TOTAL_BYTES,
            # One spare second covers starting curl.
            "time in total": start + REQUEST_SECONDS + 1 <= self.began + TOTAL_SECONDS,
        }
        broken = [limit for limit, allowed in limits.items() if not allowed]
        if broken:
            self.refused.append(f"{name}: not requested, limit reached: {', '.join(broken)}")
            return None
        self.sleep(start - moment)
        # Count the request and write it down before sending it.
        record = dict(url=url, name=name, kind=kind, cap=CAP[kind], started=now(), result="no answer recorded")
        self.requests.append(record)
        self.changed()
        start = self.clock()
        status, code, body = self.ask(url, CAP[kind])
        end = self.clock()
        self.ready, self.crt_ready = end + PAUSE, start + CRT_PAUSE if kind == CRT else self.crt_ready
        problem, again = failure(status, code)
        if problem is None and len(body) > CAP[kind]:
            problem = "over the size cap"
        if status == 429:
            self.stopped[HOSTS[kind]] = "HTTP 429"
        record.update(status=status, bytes=len(body), sha256=sha256(body), seconds=round(end - start, 1),
                      result=problem or "received", second_try_allowed=again)
        return record, None if problem else body

    def save(self, pin, der, response, url):
        self.keep(pin, der, response)
        self.saved[pin] = dict(source=url, der_bytes=len(der), response_bytes=len(response),
                               response_sha256=sha256(response))

    def done(self, record):
        print(f"{record['name']}: {record['result']}, HTTP {record['status']}, {record['bytes']} bytes, "
              f"{record['seconds']} s, {record['url']}", flush=True)
        self.changed()

    def fetch(self, row, url):
        """Try one certificate at one address. Return True if a second try is allowed."""
        answer = self.send(url, f"{row['label']} {row['role']}")
        if answer is None:
            return False
        record, body = answer
        if body is not None:
            der = only_certificate(body, text_above=url.startswith(CHROMIUM))
            if der is not None and sha256(der) == row["pin"]:
                self.save(row["pin"], der, body, url)
                record["result"] = "saved"
            else:
                record["result"] = "not the expected certificate"
        if record["kind"] == CRT:
            self.crt_failures = 0 if record["result"] == "saved" else self.crt_failures + 1
            if self.crt_failures == 2:
                self.stopped.setdefault(HOSTS[CRT], "two failures in a row")
        self.done(record)
        return record["second_try_allowed"]

    def fetch_microsoft(self, wanted):
        """Take only the wanted certificates from the one file that holds several."""
        answer = self.send(self.microsoft, "microsoft file")
        if answer is None:
            return
        record, body = answer
        if body is not None:
            found = {sha256(der): (block, der) for block, der in blocks(body)}
            taken = sorted(wanted & found.keys())
            for pin in taken:
                block, der = found[pin]
                self.save(pin, der, block, self.microsoft)
            record["result"] = f"saved {len(taken)} of {len(wanted)} missing certificates"
        self.done(record)

    def run(self):
        again = [row for row in self.rows if self.fetch(row, row["main"])]
        if again and HOSTS[MAIN] not in self.stopped:
            self.ready = self.clock() + SECOND_TRY_PAUSE
            for row in again:
                self.fetch(row, row["main"])
        wanted = {row["pin"] for row in self.rows if MICROSOFT in row["backups"]} - self.saved.keys()
        if wanted:
            self.fetch_microsoft(wanted)
        for row in self.rows:
            if row["pin"] not in self.saved and crt_url(row):
                self.fetch(row, crt_url(row))


# Report and result. A failure anywhere leaves "complete" false.

def set_name(count, total, passed):
    if count < total:
        return f"REJECT-ONLY-INCOMPLETE-{count}-of-{total}"
    return "REJECT-ONLY-COMPLETE" if passed else "REJECT-ONLY-FAILED-CHECKS"


def publish(report):
    """Replace the report in one step, and give its name to the upload step."""
    draft = WORK / "report.tmp"
    draft.write_text(json.dumps(report, indent=1) + "\n")
    os.replace(draft, REPORT)
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        output.write(f"name={report['name']}\n")


def describe(plan, run=None):
    rows, saved = plan["certificates"], run.saved if run else {}
    return dict(
        notice="Test data for rejection only. Never trust or install these certificates.",
        name=set_name(len(saved), len(rows), False), complete=False, written=now(),
        commit=os.environ.get("GITHUB_SHA"), run=os.environ.get("GITHUB_RUN_ID"),
        problems=["the run did not finish"],
        missing=[f"{row['label']} {row['role']}" for row in rows if row["pin"] not in saved],
        requests_sent=len(run.requests) if run else 0,
        bytes_received=sum(r.get("bytes", 0) for r in run.requests) if run else 0,
        bytes_reserved=sum(r["cap"] for r in run.requests) if run else 0,
        hosts_stopped=run.stopped if run else {}, not_requested=run.refused if run else [],
        checks=None,
        certificates=[{**{key: row[key] for key in ("pin", "label", "role", "issuer")}, **saved.get(row["pin"], {})}
                      for row in rows],
        requests=run.requests if run else [])


def judge(report, files, checks):
    """Return the set's name and every problem. files maps each saved file name to its SHA-256."""
    rows = report["certificates"]
    good = [row for row in rows if files.get(row["pin"] + ".der.bin") == row["pin"]]
    problems = [f"missing: {row['label']} {row['role']}" for row in rows if row not in good]
    expected = {}
    for row in rows:
        if "response_sha256" in row:
            expected[row["pin"] + ".der.bin"] = row["pin"]
            expected[row["pin"] + ".response.bin"] = row["response_sha256"]
    if files != expected:
        problems.append("the saved files do not match the report")
    if type(checks) is not dict or checks.keys() != set(CHECKS):
        problems.append("the offline checks gave no result")
    else:
        problems += [f"{name}: {text}" for name in CHECKS for text in checks[name]]
    return set_name(len(good), len(rows), not problems), problems


# Offline checks 2 to 5.

def guard():
    """Import the existing checks. Only the offline steps call this."""
    sys.path[:0] = [str(SOURCE), str(SOURCE / "installer_guard/tests")]
    from installer_guard import ca_artifact
    return ca_artifact


def check_set(rows, ders, policy, pinned_keys):
    """Return the problems that each of checks 2 to 5 finds. An empty list is a pass."""
    ca = guard()
    from cryptography import x509
    problems = {name: [] for name in CHECKS}
    wanted = {row["pin"] for row in rows}
    pins = [sha256(der) for der in ders]
    if len(pins) != len(rows) or set(pins) != wanted:
        problems["hashes"].append(f"{len(pins)} certificates instead of {len(rows)}, "
                                  f"{len(wanted - set(pins))} missing, {len(set(pins) - wanted)} unexpected")
    certs, identities = {}, {}
    for pin, der in zip(pins, ders):
        if pin in wanted:  # Parse nothing else.
            try:
                cert = x509.load_der_x509_certificate(der)
                identities[pin] = ca.certificate_identity(cert)
                certs[pin] = cert
            except Exception as error:
                problems["keys"].append(f"{pin}: cannot be read, {type(error).__name__}")

    keys = {identity["spki"] for identity in identities.values()}
    if len(keys) != len(policy.roots) + len(policy.pairs):
        problems["keys"].append(f"{len(keys)} different keys instead of {len(policy.roots) + len(policy.pairs)}")
    if not pinned_keys <= keys:
        problems["keys"].append(f"{len(pinned_keys - keys)} pinned keys are missing")
    for key, *pair in policy.pairs:
        for pin in pair:
            if pin not in identities or identities[pin]["spki"] != key:
                problems["keys"].append(f"{pin}: does not hold its pair's key")

    roots = {row["label"]: row["pin"] for row in rows if row["role"] == "signer-root"}
    for row in rows:
        if row["role"] != "signer-root":
            try:
                certs[row["pin"]].verify_directly_issued_by(certs[roots[row["issuer"]]])
            except Exception as error:
                problems["issuers"].append(f"{row['label']} {row['role']}: not proved to be signed by "
                                           f"{row['issuer']}, {type(error).__name__}")
    try:
        ca._incident_coverage(policy, list(certs.values()), [identities[pin] for pin in certs])
    except Exception as error:
        problems["incident"].append(f"{type(error).__name__}: {error}")
    return problems


def refuse_network():
    with open("/proc/net/route") as routes:
        stop_unless(os.geteuid() != 0 and len(routes.readlines()) == 1, "running as root or with a network route")


# Self-check. It uses only bytes and certificates made here, and stops at the first error.

def check_plan(plan):
    ca = guard()
    policy, rows = ca.MOZILLA_INCIDENT, plan["certificates"]
    pins = {(row["label"], row["role"]): row["pin"] for row in rows}
    pairs = {(pins[label, "original"], pins[label, "cross"]) for label, role in pins if role == "original"}
    stop_unless(len(rows) == len(pins) == len(set(pins.values())) == 20, "the list does not hold 20 certificates")
    stop_unless({pin for (_, role), pin in pins.items() if role == "signer-root"} == policy.roots
                and pairs == {pair[1:] for pair in policy.pairs}, "the list and the incident policy differ")
    stop_unless(len(policy.roots) + len(policy.pairs) == 12 and len(ca.DISTRUST_SPKI) == 11, "wrong key counts")
    for row in rows:
        crt = crt_url(row)
        issuer = {"signer-root": row["label"], "cross": "aaa-certificate-services",
                  "original": "emsign-root-cs-g3" if "-cs-" in row["label"] else "emsign-root-tls-g3"}[row["role"]]
        stop_unless(row["issuer"] == issuer and row["pin"] in row["main"].lower()
                    and row["main"].startswith("https://raw.githubusercontent.com/")
                    and row["main"].startswith(CHROMIUM) == (row["role"] == "original")
                    and (MICROSOFT in row["backups"]) == (row["role"] != "signer-root")
                    and crt == {"original": None}.get(row["role"], "https://crt.sh/?d=" + (
                        "331986" if row["label"] == "aaa-certificate-services" else row["pin"])),
                    f"the list is wrong for {row['label']} {row['role']}")
    stop_unless(plan["microsoft"].startswith("https://raw.githubusercontent.com/microsoft/Docker-Provider/"),
                "wrong address for the Microsoft file")


def check_offline_checks():
    ca = guard()
    import test_ca_artifact as make  # The repository's own helpers for synthetic certificates.
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    root_key, other_key, pair_key, wrong_key = [make.key() for _ in range(4)]
    root, other = make.issue("Root", root_key), make.issue("Other root", other_key)
    original = make.issue("Issuer", pair_key, root, root_key)
    cross = make.issue("Issuer", pair_key, other, other_key)
    pinned = {make.spki(original), make.spki(other)}

    def der(cert):
        return cert.public_bytes(serialization.Encoding.DER)

    def failed(first=original, second=cross, issuer="root", ders=None, keys=pinned):
        listed = [(root, "root", "signer-root", "root"), (other, "other", "signer-root", "other"),
                  (first, "pair", "original", issuer), (second, "pair", "cross", "other")]
        rows = [dict(pin=make.pin(cert), label=label, role=role, issuer=named) for cert, label, role, named in listed]
        policy = ca.IncidentPolicy(frozenset({make.pin(root), make.pin(other)}),
                                   ((make.spki(original), make.pin(first), make.pin(second)),))
        ders = [der(cert) for cert, *_ in listed] if ders is None else ders
        return {name for name, found in check_set(rows, ders, policy, set(keys)).items() if found}

    everything = [der(cert) for cert in (root, other, original, cross)]
    extra = der(make.issue("Extra", wrong_key))
    forged = make.issue("Issuer", pair_key, root, wrong_key)
    stop_unless(failed() == set(), "a correct set is refused")
    stop_unless("hashes" in failed(ders=everything[:3]), "a missing certificate is accepted")
    stop_unless(failed(ders=everything + [extra]) == {"hashes"}, "an extra certificate is accepted")
    stop_unless(failed(ders=everything + everything[:1]) == {"hashes"}, "a repeated certificate is accepted")
    stop_unless("hashes" in failed(ders=everything[:3] + [extra]), "a wrong hash is accepted")
    stop_unless(failed(issuer="other") == {"issuers"}, "a wrong named issuer is accepted")
    stop_unless(failed(first=forged) == {"issuers", "incident"}, "a forged signature is accepted")
    stop_unless("keys" in failed(second=make.issue("Issuer", wrong_key, other, other_key)), "a wrong key is accepted")
    stop_unless(failed(keys=pinned | {"0" * 64}) == {"keys"}, "a missing pinned key is accepted")

    # AAA signed itself with SHA-1. The library refuses that in one call and allows it in the other.
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    old = make.resign_fixture(make.issue("SHA-1 root", signer), signer, sha1=True)
    signer.public_key().verify(old.signature, old.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
    try:
        old.verify_directly_issued_by(old)
        stop_unless(False, "the library now accepts SHA-1, so review the special case")
    except ValueError:
        pass


def check_decoder_and_result():
    body = b"0 synthetic bytes, not a certificate"
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(body) + b"-----END CERTIFICATE-----\n"
    for data, text_above, expected in (
            (body, False, body), (pem, False, body), (pem.replace(b"\n", b"\r\n"), False, body),
            (b"text\n" + pem, True, body), (b"text\n" + pem, False, None), (pem + b"text\n", True, None),
            (pem + pem, True, None), (pem.replace(b"END", b"EMD"), True, None), (pem.replace(b"M", b"*"), True, None)):
        stop_unless(only_certificate(data, text_above) == expected, "the decoder is wrong for " + repr(data[:40]))

    pin, response = sha256(body), sha256(pem)
    report = {"certificates": [dict(pin=pin, label="a", role="b", response_sha256=response)]}
    files = {pin + ".der.bin": pin, pin + ".response.bin": response}
    passed = {name: [] for name in CHECKS}
    for files_now, checks, expected in (
            (files, passed, "REJECT-ONLY-COMPLETE"), (files, None, "REJECT-ONLY-FAILED-CHECKS"),
            (files, {}, "REJECT-ONLY-FAILED-CHECKS"), (files, {**passed, "keys": ["x"]}, "REJECT-ONLY-FAILED-CHECKS"),
            ({**files, "other": pin}, passed, "REJECT-ONLY-FAILED-CHECKS"),
            ({**files, pin + ".response.bin": pin}, passed, "REJECT-ONLY-FAILED-CHECKS"),
            ({**files, pin + ".der.bin": response}, passed, "REJECT-ONLY-INCOMPLETE-0-of-1"),
            ({}, passed, "REJECT-ONLY-INCOMPLETE-0-of-1")):
        name, problems = judge(report, files_now, checks)
        stop_unless(name == expected and (not problems) == (name == "REJECT-ONLY-COMPLETE"), "wrong result " + name)


def check_requests():
    """Send real curl requests to a small server inside this scope, which has no other network."""
    seen = []

    class Answers(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            if self.path == "/stall":
                self.send_response(429)
                self.send_header("Content-Length", "64")
                self.end_headers()
            if self.path in ("/slow", "/stall"):
                time.sleep(3)
                return
            status = {"/moved": 302, "/busy": 429, "/down": 503, "/gone": 404}.get(self.path, 200)
            size = {"/big": 65, "/unknown": 65, "/short": 55}.get(self.path, 64)
            self.send_response(status)
            if self.path == "/moved":
                self.send_header("Location", "/exact")
            if self.path != "/unknown":
                self.send_header("Content-Length", str(size + 9 * (self.path == "/short")))
            self.end_headers()
            self.wfile.write(b"x" * size)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Answers)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    expected = {"/exact": (None, False), "/big": ("over the size cap", False), "/unknown": ("over the size cap", False),
                "/moved": ("HTTP 302, curl code 0", False), "/gone": ("HTTP 404, curl code 0", False),
                "/busy": ("HTTP 429", False), "/stall": ("HTTP 429", False), "/down": ("HTTP 503", True),
                "/short": ("connection lost, curl code 18", True), "/slow": ("timeout", True)}
    for path, result in expected.items():
        address = f"http://127.0.0.1:{server.server_port}{path}"
        status, code, body = ask(address, 64, 1 if path in ("/slow", "/stall") else 5, "http")
        stop_unless(failure(status, code) == result and len(body) <= 64,
                    f"the request check is wrong for {path}: HTTP {status}, curl code {code}, {len(body)} bytes")
    server.shutdown()
    stop_unless(seen == list(expected), "a request was repeated or a redirect was followed")
    stop_unless(ask("http://127.0.0.1/", 64)[1] == 1, "an address without https is accepted")


def check_limits(plan):
    """Run the real download code with a pretend clock and pretend answers."""
    rows = [dict(row, pin=sha256(row["main"].encode())) for row in plan["certificates"]]
    bodies = {url: row["main"].encode() for row in rows for url in (row["main"], crt_url(row)) if url}
    pem = [b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(body) + b"-----END CERTIFICATE-----\n"
           for body in [b"not on the list"] + [row["main"].encode() for row in rows if MICROSOFT in row["backups"]]]
    bodies[plan["microsoft"]] = b"".join(pem)
    first = rows[0]["main"]

    def simulate(change, requests, saved, seconds=0.2):
        clock, sent, kept = [0.0], [], []

        def pretend(url, cap):
            sent.append((url, clock[0], clock[0] + seconds, cap))
            clock[0] += seconds
            return change(url, [entry[0] for entry in sent].count(url)) or (200, 0, bodies[url])

        def sleep(length):
            stop_unless(length >= 0, "a pause is negative")
            clock[0] += length

        pretend_plan = dict(plan, certificates=rows)
        run = Run(pretend_plan, pretend, lambda: clock[0], sleep, lambda pin, der, response: kept.append(pin),
                  lambda: json.dumps(describe(pretend_plan, run)))
        with contextlib.redirect_stdout(io.StringIO()):
            run.run()
        crt = [entry for entry in sent if entry[0].startswith("https://crt.sh/")]
        total = sum(entry[3] for entry in sent)
        stop_unless(len(sent) == len(run.requests) == requests and len(kept) == len(set(kept)) == saved,
                    f"{len(sent)} requests and {len(kept)} files instead of {requests} and {saved}")
        stop_unless(len(sent) <= 53 and len(crt) <= 12 and total <= 458_752, "a request or size limit is broken")
        stop_unless(all(later[1] - earlier[2] >= 1.999 for earlier, later in zip(sent, sent[1:]))
                    and all(later[1] - earlier[1] >= 19.999 for earlier, later in zip(crt, crt[1:])),
                    "a pause is too short")
        stop_unless(all(entry[1] + 15 <= sent[0][1] + 1200 for entry in sent), "the total time limit is broken")
        return sent, total

    def github(url):
        return not url.startswith("https://crt.sh/")

    timeout, server_error, busy, gone = (0, 28, b""), (503, 0, b""), (429, 0, b""), (404, 0, b"")
    simulate(lambda url, count: None, 20, 20)
    # The most that the limits allow: every GitHub request times out and crt.sh is slow.
    sent, total = simulate(lambda url, count: timeout if github(url) else None, 53, 12, 15)
    stop_unless(total == 458_752 and 900 < sent[-1][2] < 1100, "the largest run is not the approved size")
    sent, _ = simulate(lambda url, count: server_error if url == first and count == 1 else None, 21, 20)
    stop_unless(sent[20][0] == first and sent[20][1] - sent[19][2] >= 59.999, "the second try comes too early")
    # A wrong body gets no second try. The Microsoft file replaces it.
    sent, _ = simulate(lambda url, count: (200, 0, b"wrong") if url == first else None, 21, 20)
    stop_unless(sent[20][0] == plan["microsoft"], "the backup order is wrong")
    simulate(lambda url, count: (200, 0, b"x" * 8193) if url == first else None, 21, 20)
    # One 429 from GitHub also rules out the Microsoft file. Then crt.sh supplies 12.
    simulate(lambda url, count: busy if github(url) else None, 13, 12)
    simulate(lambda url, count: gone if github(url) else busy, 22, 0)
    simulate(lambda url, count: gone if github(url) else timeout, 23, 0)
    # Far too slow: the time limit stops the run after 12 requests of 100 seconds.
    simulate(lambda url, count: timeout, 12, 0, 100)
    run = Run(plan, None, None, None, None, None)
    try:
        run.send("https://crt.sh/?d=1", "not approved")
    except SystemExit:
        return
    sys.exit("STOP: an address that is not on the list is accepted")


# The five steps.

def prepare():
    SET.mkdir()
    probe = SET / "probe"
    keep_file(probe, b"probe")
    probe.unlink()
    publish(describe(load_plan()))
    print("The upload folder and the first report are ready. No certificate request was sent.")


def self_check():
    refuse_network()
    # The separate user must be able to list and read the folder that verify checks later.
    stop_unless(list(SET.iterdir()) == [REPORT] and REPORT.read_bytes(), "the upload folder is not ready")
    plan = load_plan()
    for step in (lambda: check_plan(plan), check_offline_checks, check_decoder_and_result, check_requests,
                 lambda: check_limits(plan)):
        step()
    print("PASS: self-check.")


def keep_file(path, data):
    with open(path, "xb") as file:
        file.write(data)


def download():
    plan = load_plan()

    def keep(pin, der, response):
        keep_file(SET / f"{pin}.response.bin", response)
        keep_file(SET / f"{pin}.der.bin", der)

    run = Run(plan, ask, time.monotonic, time.sleep, keep, lambda: publish(describe(plan, run)))
    run.run()
    publish(describe(plan, run))
    print(f"{len(run.saved)} of {len(run.rows)} certificates in {len(run.requests)} requests.")


def verify():
    refuse_network()
    ca = guard()
    ders = [path.read_bytes() for path in sorted(SET.glob("*.der.bin"))]
    problems = check_set(load_plan()["certificates"], ders, ca.MOZILLA_INCIDENT, ca.DISTRUST_SPKI)
    print(json.dumps(problems, indent=1))
    sys.exit(any(problems.values()))


def finish():
    report = json.loads(REPORT.read_text())
    files = {path.name: sha256(path.read_bytes()) for path in SET.iterdir() if path != REPORT}
    try:
        checks = json.loads(CHECK_RESULTS.read_text())
    except (OSError, ValueError):
        checks = None
    name, problems = judge(report, files, checks)
    report.update(name=name, complete=not problems, written=now(), problems=problems, checks=checks)
    publish(report)
    print(name)
    for problem in problems:
        print("FAIL:", problem)
    sys.exit(bool(problems))


if __name__ == "__main__":
    steps = {"prepare": prepare, "self-check": self_check, "download": download, "verify": verify, "finish": finish}
    stop_unless(len(sys.argv) == 2 and sys.argv[1] in steps, __doc__)
    os.umask(0o022)  # The separate user must be able to read the results.
    steps[sys.argv[1]]()
