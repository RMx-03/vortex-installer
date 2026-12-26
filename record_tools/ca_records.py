"""Prepare, read and check the four signed certificate records.

README.md in this folder gives the setup and the commands for each person.

This tool never creates, reads or asks for a private key. It never signs, uses no
network and changes no trust setting. It writes at most one new file, and never
overwrites a file. Exit status 0 means success, 1 a refusal, and 2 a wrong command
or an unexpected error.

Parsing, hashing and the rules come from installer_guard/ca_artifact.py. That file
keeps most of them in private helpers, so this tool uses names such as ca._pins.
"""
import argparse
import json
import platform
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives.serialization import Encoding

sys.path.append(str(Path(__file__).resolve().parents[1]))
from installer_guard import ca_artifact as ca  # noqa: E402

# Certificate names can be written differently by other versions, which would change the records.
VERSIONS = {"Python": "3.11.18", "cryptography": "51.0.1"}
SCOPE = "passive-mozilla-candidate"
CERTIFICATES, OLDER, KNOWN_BAD = "cacert.pem", "older-cacert.pem", "known-bad.pem"
PUBLIC_KEY_START = bytes.fromhex("302a300506032b6570032100")
TIME = "%Y-%m-%dT%H:%M:%SZ"
DAY = 86400

# ca_artifact.py names these fields inside its functions, so they are repeated here.
RECORDS = {
    "identity": {"scope", "source_head", "artifact_sha256", "size", "origin", "corpus_sha256", "corpus_der"},
    "publisher": {"origin", "artifact_sha256", "size"},
    "baseline": {"origin", "roots"},
    "review": {"identity_sha256", "provenance_sha256", "baseline_sha256", "corpus_sha256", "decision_sha256",
               "distrust_sha256", "incident_policy_sha256", "anchors", "added", "removed", "deny_der", "deny_spki",
               "advisory_checked_at", "upstream_reviewed_at", "reviewed_at", "expires_at"},
}
HASH_LISTS = {"corpus_der", "roots", "added", "removed", "deny_der", "deny_spki"}
FACTS = {"der", "spki", "subject", "issuer", "serial", "not_before", "not_after", "ca", "key_cert_sign", "eku"}


# Files

def read(path):
    with open(path, "rb") as stream:
        data = stream.read(ca.MAX_BYTES + 1)
    ca._require(0 < len(data) <= ca.MAX_BYTES, f"{path} is empty or too large")
    return data


def write_new(path, data):
    with open(path, "xb") as stream:  # "x" refuses a file that already exists.
        stream.write(data)
    print(f"wrote  {path}\nsha256 {ca._sha(data)}\nbytes  {len(data)}")


# Certificates

def fingerprints(pem):
    """Return the SHA-256 of every certificate, in order. Refuse a duplicate."""
    found = sorted(ca.certificate_identity(cert)["der"] for cert in ca._certificates(pem))
    ca._pins(found)
    return found


def known_bad_pem(ders):
    """Return the one fixed format: ordered by SHA-256, 64 characters a line, LF line endings."""
    ders = sorted(ders, key=ca._sha)
    ca._require([ca._sha(der) for der in ders] == sorted(ca.DISTRUST_DER),
                f"these are not exactly the {len(ca.DISTRUST_DER)} pinned known-bad certificates")
    return "".join(map(ssl.DER_cert_to_PEM_cert, ders)).encode("ascii")


def known_bad(pem):
    """Return the certificates of a known-bad file. Refuse any other content or format."""
    certs = ca._certificates(pem)
    ca._require(known_bad_pem([cert.public_bytes(Encoding.DER) for cert in certs]) == pem,
                "the known-bad file is not in the fixed format")
    return certs


# Records

def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def window(review):
    """Return the first and last second at which the final check can accept these times.

    The limits repeat those in ca._check_review, which only runs on a signed review.
    """
    first = max(review["reviewed_at"], review["advisory_checked_at"], review["upstream_reviewed_at"])
    last = min(review["expires_at"] - 1, review["advisory_checked_at"] + DAY, review["upstream_reviewed_at"] + 30 * DAY)
    ca._require(first <= last and review["expires_at"] <= review["reviewed_at"] + 7 * DAY,
                "wrong time order or limits: the final check could never accept these four times")
    return first, last


def parse(raw, role=None):
    """Return the fields of a record. Refuse bytes that are not in the one required form."""
    try:
        data = json.loads(raw)
        exact = type(data) is dict and canonical(data) == raw
    except (ValueError, RecursionError):
        exact = False
    ca._require(exact, "the record is not one line of JSON in the exact required form")
    found = data.get("role")
    ca._require(type(found) is str and found in RECORDS and role in (None, found), "wrong or unknown role")
    ca._require(data.keys() == RECORDS[found] | {"role"}, "missing or extra field")
    fixed = {"scope": SCOPE, "source_head": ca.PUBLIC_SOURCE, "decision_sha256": ca.TRUST_DECISION,
             "distrust_sha256": ca.DISTRUST_DECISION,
             "incident_policy_sha256": ca.incident_policy_sha256(ca.MOZILLA_INCIDENT)}
    for name, value in data.items():
        if name in fixed:
            ca._require(value == fixed[name], f"{name} is not the value in ca_artifact.py")
        elif name.endswith("_sha256"):
            ca._require(ca._digest(value), f"{name} is not a hash")
        elif name.endswith("_at") or name == "size":
            ca._require(type(value) is int, f"{name} is not a whole number")
        elif name in HASH_LISTS:
            ca._pins(value)
        elif name == "origin":
            ca._origin(value, SCOPE, candidate=found != "baseline")
        elif name == "anchors":
            ca._require(type(value) is list and all(type(row) is dict and row.keys() == FACTS for row in value),
                        "a root does not have exactly the ten facts")
            ca._pins([row["der"] for row in value])
    ca._require(data.get("roots") != [], "the older release has no roots")
    if found == "review":
        window(data)
    return data


def record(role, **fields):
    raw = canonical({"role": role, **fields})
    parse(raw, role)
    return raw


def origin(tag, commit):
    return {"repository": "https://github.com/certifi/python-certifi", "path": "certifi/cacert.pem",
            "license": "MPL-2.0", "retrieval": "independently-authenticated-release", "tag": tag, "commit": commit}


def publisher_fields(pem, tag, commit):
    fingerprints(pem)  # Refuse a file that is not a list of different certificates.
    return {"origin": origin(tag, commit), "artifact_sha256": ca._sha(pem), "size": len(pem)}


def publisher_record(pem, tag, commit):
    return record("publisher", **publisher_fields(pem, tag, commit))


def identity_record(pem, bad, tag, commit):
    known_bad(bad)
    return record("identity", **publisher_fields(pem, tag, commit), scope=SCOPE, source_head=ca.PUBLIC_SOURCE,
                  corpus_sha256=ca._sha(bad), corpus_der=fingerprints(bad))


def baseline_record(older, tag, commit):
    return record("baseline", origin=origin(tag, commit), roots=fingerprints(older))


def review_record(pem, bad, identity, publisher, baseline, times):
    """Build the review from the files and the three other records. This checks no signature."""
    new, prior = parse(identity, "identity")["origin"], parse(baseline, "baseline")
    old = prior["origin"]
    release = new["tag"], new["commit"]
    ca._require(identity == identity_record(pem, bad, *release) and publisher == publisher_record(pem, *release),
                "identity.json or publisher.json does not match the certificate files or the other record")

    def date(source):
        return [int(part) for part in source["tag"].split(".")]
    ca._require(date(old) < date(new) and old["commit"] != new["commit"], "the baseline is not an older release")

    # Apply the certificate rules now, so that nobody signs a review that must fail later.
    certs, corpus = ca._certificates(pem), known_bad(bad)
    rows = ca._anchors(certs, times["reviewed_at"])
    keys = ca._incident_coverage(ca.MOZILLA_INCIDENT, corpus, [ca.certificate_identity(cert) for cert in corpus])
    ca._reject_distrusted_routes(certs, corpus, ca.DISTRUST_DER, ca.DISTRUST_SPKI | keys)
    current, previous = {row["der"] for row in rows}, set(prior["roots"])
    return record("review", identity_sha256=ca._sha(identity), provenance_sha256=ca._sha(publisher),
                  baseline_sha256=ca._sha(baseline), corpus_sha256=ca._sha(bad),
                  decision_sha256=ca.TRUST_DECISION, distrust_sha256=ca.DISTRUST_DECISION,
                  incident_policy_sha256=ca.incident_policy_sha256(ca.MOZILLA_INCIDENT), anchors=rows,
                  added=sorted(current - previous), removed=sorted(previous - current),
                  deny_der=[], deny_spki=[], **times)


# Final check

def public_key(path):
    data = read(path)
    ca._require(len(data) == 44 and data.startswith(PUBLIC_KEY_START), f"{path} is not a 44-byte Ed25519 public key")
    return data[len(PUBLIC_KEY_START):]


def load(folder, active_review, revoked):
    """Return the three arguments of ca.assess_mozilla_candidate. A missing file is an error."""
    def signed(role):
        return ca.Signed(read(folder / f"{role}.json"), read(folder / f"{role}.sig"))
    evidence = ca.Evidence(identity=signed("identity"), provenance=signed("publisher"), baseline=signed("baseline"),
                           review=signed("review"), corpus=read(folder / KNOWN_BAD))
    authority = ca.PassiveAuthority(
        publisher_key=public_key(folder / "publisher.pub.der"), identity_key=public_key(folder / "identity.pub.der"),
        reviewer_key=public_key(folder / "reviewer.pub.der"), active_review_sha256=active_review,
        revoked_artifacts=frozenset() if revoked == ["none"] else frozenset(revoked))
    return read(folder / CERTIFICATES), evidence, authority


# Commands

def pack_command(options):
    files = sorted(options.folder.glob("*.der.bin"))
    write_new(options.output, known_bad_pem([read(path) for path in files]))


def hashes_command(options):
    print(*fingerprints(read(options.file)), sep="\n")


def anchors_command(options):
    pem = read(options.file)
    fingerprints(pem)
    rows = sorted(map(ca.certificate_identity, ca._certificates(pem)), key=lambda row: row["der"])
    print(json.dumps(rows, indent=1, sort_keys=True))


def identity_command(options):
    folder = options.folder
    write_new(folder / "identity.json", identity_record(read(folder / CERTIFICATES), read(folder / KNOWN_BAD),
                                                        options.tag, options.commit))


def publisher_command(options):
    folder = options.folder
    write_new(folder / "publisher.json", publisher_record(read(folder / CERTIFICATES), options.tag, options.commit))


def baseline_command(options):
    folder = options.folder
    write_new(folder / "baseline.json", baseline_record(read(folder / OLDER), options.tag, options.commit))


def review_command(options):
    folder = options.folder
    others = [read(folder / f"{role}.json") for role in ("identity", "publisher", "baseline")]
    times = {name: getattr(options, name) for name in RECORDS["review"] if name.endswith("_at")}
    write_new(folder / "review.json",
              review_record(read(folder / CERTIFICATES), read(folder / KNOWN_BAD), *others, times))


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime(TIME)


def show_command(options):
    raw = read(options.file)
    data = parse(raw)
    print(f"file   {options.file}\nsha256 {ca._sha(raw)}\nbytes  {len(raw)}")
    if data["role"] == "review":
        for name in ("advisory_checked_at", "upstream_reviewed_at", "reviewed_at", "expires_at"):
            print(name, "is", utc(data[name]))
        print("The final check can accept these times from {} to {}.".format(*map(utc, window(data))))
        print(len(data["anchors"]), "roots,", len(data["added"]), "added,", len(data["removed"]), "removed")
    # Other letters stay as \u codes, so that no name can hide or reorder text on the screen.
    print(json.dumps(data, indent=1, sort_keys=True))
    print("Only the form was checked. This record was not compared with the certificate files.")


def check_command(options):
    pem, evidence, authority = load(options.folder, options.active_review, options.revoked)
    for role in ("identity", "publisher", "reviewer"):
        print(f"{role} key {getattr(authority, role + '_key').hex()}")
    print("active review", options.active_review)
    print("revoked files", *options.revoked)
    result = ca.assess_mozilla_candidate(pem, evidence, authority)
    ca._require(result.state is ca.State.CERTIFICATE_POLICY_REVIEWED,
                f"the check ended in another state: {result.state.value}")
    print(f"PASS: {result.state.value}\ncertificate file {result.artifact_sha256}")
    print("This result approves no download, installation or real use.")


def typed_time(text):
    at = datetime.strptime(text, TIME).replace(tzinfo=timezone.utc)
    if at.strftime(TIME) != text:
        raise ValueError(text)
    return int(at.timestamp())


def parser():
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                  allow_abbrev=False)
    commands = top.add_subparsers(required=True, metavar="COMMAND")

    def command(name, run, text):
        added = commands.add_parser(name, help=text, description=text, allow_abbrev=False)
        added.set_defaults(run=run)
        return added

    pack = command("pack-known-bad", pack_command, "build the known-bad file from a folder of .der.bin files")
    pack.add_argument("folder", type=Path)
    pack.add_argument("output", type=Path, help="the new file, normally " + KNOWN_BAD)
    command("hashes", hashes_command, "list the SHA-256 of every certificate in a PEM file").add_argument("file")
    command("anchors", anchors_command, "list the ten facts of every certificate in a PEM file").add_argument("file")
    command("show", show_command, "show a record from its exact bytes").add_argument("file")

    for name, run, files in (("identity", identity_command, f"{CERTIFICATES} and {KNOWN_BAD}"),
                             ("publisher", publisher_command, CERTIFICATES),
                             ("baseline", baseline_command, OLDER)):
        build = command(name, run, f"write FOLDER/{name}.json from {files} in FOLDER")
        build.add_argument("folder", type=Path)
        build.add_argument("--tag", required=True, help="the certifi release, such as 2026.10.23")
        build.add_argument("--commit", required=True, help="the 40-character certifi commit of that release")

    review = command("review", review_command, "write FOLDER/review.json from the files and other records in FOLDER")
    review.add_argument("folder", type=Path)
    for name in ("--advisory-checked-at", "--upstream-reviewed-at", "--reviewed-at", "--expires-at"):
        review.add_argument(name, required=True, type=typed_time, metavar="TIME", help="UTC, YYYY-MM-DDTHH:MM:SSZ")

    check = command("check", check_command, "run the final check on the thirteen files in FOLDER")
    check.add_argument("folder", type=Path)
    check.add_argument("--active-review", required=True, metavar="SHA256", help="the one review that counts")
    check.add_argument("--revoked", required=True, nargs="+", action="extend", metavar="SHA256",
                       help="every blocked certificate file, or the word none")
    return top


def reason(error):
    """Join an error with its causes, because ca_artifact.py keeps the details there."""
    parts = []
    while error is not None:
        parts.append(str(error) or type(error).__name__)
        error = error.__cause__
    return ": ".join(parts)


def main(arguments=None):
    options = parser().parse_args(arguments)
    try:
        found = {"Python": platform.python_version(), "cryptography": cryptography.__version__}
        ca._require(found == VERSIONS, f"this tool needs {VERSIONS}, not {found}")
        options.run(options)
    except (ca.Denied, OSError) as error:
        print("REFUSED:", reason(error), file=sys.stderr)
        return 1
    except Exception as error:
        print(f"ERROR: {type(error).__name__}: {reason(error)}. Treat this as a refusal.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
