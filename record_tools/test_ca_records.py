"""Tests for ca_records.py. Every certificate, key and record here is made up at run time.

What these tests cannot prove: that the real certificate file, the 20 known-bad certificates
and real signatures pass. ca_artifact.py accepts only the real file, by size and Git hash.

- Without a stand-in, the complete check must refuse a made-up set at that comparison.
- One test replaces the Git hash and pads a made-up file to the real size. The complete check
  then passes. This shows that the parts work together, not that the real file passes.
- ca._check_review, the last part of the check, also runs separately on changed sets.
- One test replaces the whole result, only to see which exit status each outcome gives.

Four made-up certificates replace the 20 pinned known-bad ones in all tests, except where one
test runs the tool as a separate program with the real pins. No other rule is changed.

These are not part of the 145 guard tests. Run with: python3.11 -I -B test_ca_records.py
"""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path += [str(HERE), str(HERE.parent / "installer_guard/tests")]
import ca_records as tool  # noqa: E402
import test_ca_artifact as made_up  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

ca, sha, pin = tool.ca, made_up.sha, made_up.pin
NEW = ("--tag", "2026.10.23", "--commit", "b" * 40)
OLD = ("--tag", "2026.10.1", "--commit", "a" * 40)
SIGNERS = {"identity": "identity", "publisher": "publisher", "baseline": "publisher", "review": "reviewer"}
SIZE_AND_HASH_RULE = "changed upstream PEM bytes"
FOREIGN = "\u0151\u202e"  # A Hungarian letter, and a control character that reverses text on a screen.


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def one_line(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def run(*arguments):
    """Run one command. Return its exit status and everything it printed."""
    text = io.StringIO()
    with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
        try:
            code = tool.main([str(item) for item in arguments])
        except SystemExit as stop:
            code = stop.code
    return code, text.getvalue()


class RecordTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name) / "records"
        self.folder.mkdir()
        self.bad_folder = Path(temporary.name) / "bad"
        self.bad_folder.mkdir()

        self.bad = made_up.synthetic_incident()
        primary, alternate, original, cross = self.bad
        policy = ca.IncidentPolicy(frozenset({pin(primary), pin(alternate)}),
                                   ((made_up.spki(original), pin(original), pin(cross)),))
        for name, value in {"MOZILLA_INCIDENT": policy, "DISTRUST_DER": frozenset(map(pin, self.bad)),
                            "DISTRUST_SPKI": frozenset(map(made_up.spki, self.bad))}.items():
            patcher = patch.object(ca, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for cert in self.bad:
            (self.bad_folder / f"{pin(cert)}.der.bin").write_bytes(cert.public_bytes(Encoding.DER))
        (self.bad_folder / "report.json").write_text("{}")

        self.kept, self.added, self.removed = (
            made_up.issue(f"Made-up root {name}", made_up.key()) for name in ("kept", FOREIGN, "removed"))
        self.write("cacert.pem", made_up.pem(self.kept) + made_up.pem(self.added))
        self.write("older-cacert.pem", made_up.pem(self.kept) + made_up.pem(self.removed))
        now = int(time.time())
        self.times = {"advisory_checked_at": now - 120, "upstream_reviewed_at": now - 3600,
                      "reviewed_at": now - 60, "expires_at": now + 86400}
        self.keys = {name: ed25519.Ed25519PrivateKey.generate() for name in ("identity", "publisher", "reviewer")}

    # Helpers

    def write(self, name, data):
        (self.folder / name).write_bytes(data)

    def read(self, name):
        return (self.folder / name).read_bytes()

    def succeed(self, *arguments):
        code, text = run(*arguments)
        self.assertEqual(code, 0, text)
        return text

    def refuse(self, expected, *arguments, code=1):
        actual, text = run(*arguments)
        self.assertEqual(actual, code, text)
        self.assertIn(expected, text)
        self.assertNotIn("PASS", text)

    def build_review(self, **times):
        options = [part for name, value in {**self.times, **times}.items()
                   for part in ("--" + name.replace("_", "-"), utc(value))]
        return ["review", self.folder, *options]

    def build_three(self):
        self.succeed("pack-known-bad", self.bad_folder, self.folder / "known-bad.pem")
        self.succeed("identity", self.folder, *NEW)
        self.succeed("publisher", self.folder, *NEW)
        self.succeed("baseline", self.folder, *OLD)

    def sign(self, role, signer=None):
        self.write(f"{role}.sig", self.keys[signer or SIGNERS[role]].sign(self.read(f"{role}.json")))

    def write_public_keys(self):
        for name, private in self.keys.items():
            self.write(f"{name}.pub.der", private.public_key().public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo))

    def complete(self):
        self.build_three()
        self.succeed(*self.build_review())
        self.write_public_keys()
        for role in SIGNERS:
            self.sign(role)

    def check(self, active=None, revoked=("none",)):
        return ["check", self.folder, "--active-review", active or sha(self.read("review.json")), "--revoked", *revoked]

    def review_rules(self, now=None):
        """Run the unchanged rules that follow the size and hash comparison."""
        pem, evidence, authority = tool.load(self.folder, sha(self.read("review.json")), ["none"])
        return ca._check_review(pem, evidence, authority, json.loads(evidence.identity.payload),
                                int(time.time()) if now is None else now, tool.SCOPE, ca.MOZILLA_INCIDENT)

    # Known-bad file and lists

    def test_known_bad_file_has_one_fixed_format(self):
        target = self.folder / "known-bad.pem"
        self.succeed("pack-known-bad", self.bad_folder, target)
        expected = b"".join(made_up.pem(cert) for cert in sorted(self.bad, key=pin))
        self.assertEqual(target.read_bytes(), expected)
        for changed in (expected.replace(b"\n", b"\r\n"), b"# note\n" + expected,
                        b"".join(made_up.pem(cert) for cert in sorted(self.bad, key=pin, reverse=True))):
            target.write_bytes(changed)
            self.refuse("not in the fixed format", "identity", self.folder, *NEW)

    def test_known_bad_file_needs_exactly_the_pinned_certificates(self):
        target = self.folder / "known-bad.pem"
        first = self.bad_folder / f"{pin(self.bad[0])}.der.bin"
        der = first.read_bytes()
        extra = self.bad_folder / "extra.der.bin"
        for path, data in ((first, None), (first, der[:-1] + bytes([der[-1] ^ 1])), (extra, der),
                           (extra, self.kept.public_bytes(Encoding.DER))):
            if data is None:
                path.unlink()
            else:
                path.write_bytes(data)
            with self.subTest(file=path.name, missing=data is None):
                self.refuse("not exactly the 4 pinned", "pack-known-bad", self.bad_folder, target)
                self.assertFalse(target.exists())
            extra.unlink(missing_ok=True)
            first.write_bytes(der)
        self.succeed("pack-known-bad", self.bad_folder, target)

    def test_hashes_are_sorted_and_duplicates_are_refused(self):
        path = self.folder / "cacert.pem"
        self.assertEqual(self.succeed("hashes", path).split(), sorted([pin(self.kept), pin(self.added)]))
        path.write_bytes(path.read_bytes() + made_up.pem(self.kept))
        for command in ("hashes", "anchors"):
            self.refuse("ambiguous fingerprint inventory", command, path)
        self.refuse("ambiguous fingerprint inventory", "publisher", self.folder, *NEW)
        path.write_bytes(b"<html>not a certificate</html>")
        self.refuse("unexpected material in PEM", "publisher", self.folder, *NEW)

    def facts(self, cert, name):
        return {"der": pin(cert), "spki": made_up.spki(cert), "subject": f"CN=Made-up root {name}",
                "issuer": f"CN=Made-up root {name}", "serial": str(cert.serial_number),
                "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
                "ca": True, "key_cert_sign": None, "eku": None}

    def both_facts(self):
        return sorted([self.facts(self.kept, "kept"), self.facts(self.added, FOREIGN)], key=lambda row: row["der"])

    def test_anchors_lists_ten_facts(self):
        text = self.succeed("anchors", self.folder / "cacert.pem")
        self.assertEqual(one_line(json.loads(text)), one_line(self.both_facts()))
        self.assertTrue(text.isascii())

    # Building records

    def test_records_have_the_exact_expected_bytes(self):
        self.build_three()
        self.succeed(*self.build_review())
        origin = {"repository": "https://github.com/certifi/python-certifi", "path": "certifi/cacert.pem",
                  "license": "MPL-2.0", "retrieval": "independently-authenticated-release",
                  "tag": "2026.10.23", "commit": "b" * 40}
        pem, bad = self.read("cacert.pem"), self.read("known-bad.pem")
        artifact = {"origin": origin, "artifact_sha256": sha(pem), "size": len(pem)}
        self.assertEqual(self.read("publisher.json"), one_line({"role": "publisher", **artifact}))
        self.assertEqual(self.read("identity.json"), one_line({
            "role": "identity", **artifact, "scope": "passive-mozilla-candidate",
            "source_head": "85cbe8f9bfc192792c97bc6b4669c7b106b47212",
            "corpus_sha256": sha(bad), "corpus_der": sorted(map(pin, self.bad))}))
        self.assertEqual(self.read("baseline.json"), one_line({
            "role": "baseline", "origin": {**origin, "tag": "2026.10.1", "commit": "a" * 40},
            "roots": sorted([pin(self.kept), pin(self.removed)])}))
        self.assertEqual(self.read("review.json"), one_line({
            "role": "review", "identity_sha256": sha(self.read("identity.json")),
            "provenance_sha256": sha(self.read("publisher.json")), "baseline_sha256": sha(self.read("baseline.json")),
            "corpus_sha256": sha(bad),
            "decision_sha256": "9cbdb7d891d73c908c21412ce6e6987962e3e76dd7705b8744df0ab6a47f68d3",
            "distrust_sha256": "ce6a491b44f0a554cad476961a862e548b3e2b4a51370ffe510adb5d71771375",
            "incident_policy_sha256": ca.incident_policy_sha256(ca.MOZILLA_INCIDENT), "anchors": self.both_facts(),
            "added": [pin(self.added)], "removed": [pin(self.removed)], "deny_der": [], "deny_spki": [],
            **self.times}))

    def test_files_are_never_overwritten(self):
        self.build_three()
        self.succeed(*self.build_review())
        before = {path.name: path.read_bytes() for path in self.folder.iterdir()}
        for command in (["pack-known-bad", self.bad_folder, self.folder / "known-bad.pem"],
                        ["identity", self.folder, *NEW], ["publisher", self.folder, *NEW],
                        ["baseline", self.folder, *OLD], self.build_review()):
            self.refuse("File exists", *command)
        self.assertEqual({path.name: path.read_bytes() for path in self.folder.iterdir()}, before)

    def test_missing_or_unclear_input_is_refused(self):
        self.refuse("required", "publisher", self.folder, "--tag", "2026.10.23", code=2)
        self.refuse("required", *self.build_review()[:-2], code=2)
        self.refuse("required", "check", self.folder, "--active-review", "0" * 64, code=2)
        self.refuse("required", "check", self.folder, "--revoked", "none", code=2)
        for tag, commit in (("2026.10.24", "b" * 40), ("latest", "b" * 40), ("2026.10.23", "b" * 39),
                            ("2026.10.23", "B" * 40), ("2026.10.23", "main")):
            with self.subTest(tag=tag, commit=commit):
                self.refuse("REFUSED", "publisher", self.folder, "--tag", tag, "--commit", commit)
        for typed in ("now", "", "1798250000", "2026-12-26", "2026-12-26T10:00:00", "2026-12-26T10:00:00+01:00",
                      "2026-1-2T03:04:05Z", "2026-02-30T00:00:00Z"):
            with self.subTest(time=typed):
                self.refuse("invalid typed_time value", *self.build_review()[:-1], typed, code=2)
        self.refuse("No such file", "identity", self.folder, *NEW)  # The known-bad file does not exist yet.
        self.assertEqual({path.name for path in self.folder.iterdir()}, {"cacert.pem", "older-cacert.pem"})

    def test_review_times_must_be_possible(self):
        self.build_three()
        start, day = self.times["reviewed_at"], 86400
        for times in ({"expires_at": start}, {"expires_at": start - 1}, {"expires_at": start + 7 * day + 1},
                      {"advisory_checked_at": start - day - 1}, {"upstream_reviewed_at": start - 30 * day - 1},
                      {"advisory_checked_at": self.times["expires_at"]}):
            with self.subTest(**times):
                self.refuse("wrong time order", *self.build_review(**times))
        self.assertFalse((self.folder / "review.json").exists())
        self.succeed(*self.build_review(expires_at=start + 7 * day))

    def test_review_refuses_records_that_do_not_fit_the_files(self):
        self.build_three()
        good = {name: self.read(name) for name in ("identity.json", "publisher.json", "baseline.json", "cacert.pem")}
        older = json.loads(good["baseline.json"])
        for name, data, expected in (
                ("cacert.pem", made_up.pem(self.kept), "does not match"),
                ("identity.json", good["publisher.json"], "wrong or unknown role"),
                ("publisher.json", good["publisher.json"].replace(b"b" * 40, b"c" * 40), "does not match"),
                ("baseline.json", one_line({**older, "origin": {**older["origin"], "tag": "2026.11.20"}}), "older"),
                ("baseline.json", one_line({**older, "origin": {**older["origin"], "tag": "2026.10.23"}}), "older"),
                ("baseline.json", one_line({**older, "origin": {**older["origin"], "commit": "b" * 40}}), "older"),
                ("baseline.json", one_line({**older, "roots": []}), "no roots")):
            with self.subTest(file=name, expected=expected):
                self.write(name, data)
                self.refuse(expected, *self.build_review())
                self.write(name, good[name])
        self.succeed(*self.build_review())

    def test_review_refuses_a_root_that_signed_a_known_bad_certificate(self):
        self.write("cacert.pem", made_up.pem(self.kept) + made_up.pem(self.bad[0]))
        self.build_three()
        self.refuse("reaches trust anchor", *self.build_review())

    def test_review_refuses_an_expired_root(self):
        self.write("cacert.pem", made_up.pem(self.kept)
                   + made_up.pem(made_up.issue("Made-up expired root", made_up.key(), expired=True)))
        self.build_three()
        self.refuse("ineligible server trust anchor", *self.build_review())

    # Readable copy

    def test_show_prints_every_record(self):
        self.build_three()
        self.succeed(*self.build_review())
        for role in SIGNERS:
            path = self.folder / f"{role}.json"
            text = self.succeed("show", path)
            self.assertIn(sha(path.read_bytes()), text)
            self.assertEqual(json.loads(text[text.index("{"):text.rindex("}") + 1]), json.loads(path.read_bytes()))
            self.assertTrue(text.isascii())
            self.assertTrue(text.endswith("This record was not compared with the certificate files.\n"))
        for value in self.times.values():
            self.assertIn(utc(value), text)
        self.assertIn("2 roots, 1 added, 1 removed", text)

    def test_show_refuses_any_other_form(self):
        self.build_three()
        self.succeed(*self.build_review())
        raw = {role: self.read(f"{role}.json") for role in SIGNERS}
        data = {role: json.loads(value) for role, value in raw.items()}
        path = self.folder / "changed.json"

        def refused(changed, expected):
            path.write_bytes(changed)
            with self.subTest(expected=expected, start=changed[:40]):
                self.refuse(expected, "show", path)

        text = raw["publisher"]
        for changed in (text + b"\n", b" " + text, text.replace(b":", b": ", 1), text[:-1], text + text, b"[]", b"\xff",
                        text.decode().encode("utf-16"), text.replace(b'{"artifact', b'{"size":1,"artifact', 1),
                        json.dumps(data["publisher"], indent=1).encode()):
            refused(changed, "exact required form")
        without = {name: value for name, value in data["publisher"].items() if name != "size"}
        for changed, expected in (
                (without, "missing or extra field"), ({**data["publisher"], "note": "extra"}, "missing or extra field"),
                ({**data["publisher"], "role": "baseline"}, "missing or extra field"),
                ({**data["publisher"], "role": "other"}, "wrong or unknown role"),
                ({**data["publisher"], "role": ["publisher"]}, "wrong or unknown role"),
                ({**data["publisher"], "size": True}, "size is not a whole number"),
                ({**data["publisher"], "size": "1"}, "size is not a whole number"),
                ({**data["publisher"], "artifact_sha256": "A" * 64}, "artifact_sha256 is not a hash"),
                ({**data["identity"], "source_head": "c" * 40}, "source_head is not the value"),
                ({**data["identity"], "corpus_der": data["identity"]["corpus_der"][::-1]}, "ambiguous fingerprint"),
                ({**data["baseline"], "roots": data["baseline"]["roots"][:1] * 2}, "ambiguous fingerprint"),
                ({**data["review"], "decision_sha256": "0" * 64}, "decision_sha256 is not the value"),
                ({**data["review"], "anchors": data["review"]["anchors"][::-1]}, "ambiguous fingerprint"),
                ({**data["review"], "anchors": [{"der": "0" * 64}]}, "ten facts"),
                ({**data["review"], "reviewed_at": 1.5}, "reviewed_at is not a whole number"),
                ({**data["review"], "expires_at": self.times["reviewed_at"]}, "wrong time order")):
            refused(one_line(changed), expected)

    # Final check

    def test_a_good_made_up_set_passes_every_rule_except_size_and_hash(self):
        self.complete()
        self.refuse(SIZE_AND_HASH_RULE, *self.check())
        self.assertEqual(self.review_rules(), self.times["reviewed_at"])

    def test_a_made_up_set_passes_the_complete_check_with_a_stand_in_git_hash(self):
        """This shows that the parts work together. It does not show that the real file passes."""
        pem = self.read("cacert.pem")
        # A comment line gives the file the one accepted size.
        self.write("cacert.pem", pem + b"#" * (235863 - len(pem) - 1) + b"\n")
        self.assertEqual(len(self.read("cacert.pem")), 235863)
        self.complete()
        self.refuse(SIZE_AND_HASH_RULE, *self.check())
        fixed = Mock(**{"hexdigest.return_value": "7b1cc2d81b6a3ae341aeb34225a0bb03842c53c6"})
        with patch.object(ca.hashlib, "sha1", return_value=fixed) as git_hash:
            self.assertIn("PASS: CERTIFICATE_POLICY_REVIEWED", self.succeed(*self.check()))
            self.assertEqual(git_hash.call_count, 1)  # Nothing else in the check used the stand-in.
            self.write("publisher.json", self.read("publisher.json").replace(b"b" * 40, b"c" * 40))
            self.sign("publisher")
            self.refuse("does not bind approved artifact", *self.check())

    def test_check_refuses_changes_before_the_size_and_hash_rule(self):
        self.complete()
        good = {path.name: path.read_bytes() for path in self.folder.iterdir()}

        def changed(name):
            return good[name][:-9] + bytes([good[name][-9] ^ 1]) + good[name][-8:]

        for files, expected in (
                ({"cacert.pem": good["cacert.pem"] + b"\n"}, "incorrect source or bytes"),
                ({"identity.json": changed("identity.json")}, "InvalidSignature"),
                ({"identity.sig": changed("identity.sig")}, "InvalidSignature"),
                ({"identity.sig": good["identity.sig"][:-1]}, "invalid signed record"),
                ({"identity.pub.der": good["publisher.pub.der"], "publisher.pub.der": good["identity.pub.der"]},
                 "InvalidSignature"),
                ({"reviewer.pub.der": good["publisher.pub.der"]}, "invalid independent review authorities"),
                ({"reviewer.pub.der": good["reviewer.pub.der"][12:]}, "not a 44-byte Ed25519 public key"),
                ({"reviewer.pub.der": b"\0" + good["reviewer.pub.der"][1:]}, "not a 44-byte Ed25519 public key"),
                ({"identity.json": good["publisher.json"],
                  "identity.sig": self.keys["identity"].sign(good["publisher.json"])}, "unexpected signed record")):
            with self.subTest(files=sorted(files), expected=expected):
                for name, data in files.items():
                    self.write(name, data)
                self.refuse(expected, *self.check())
                for name in files:
                    self.write(name, good[name])
        self.refuse(SIZE_AND_HASH_RULE, *self.check())

    def test_check_needs_every_file(self):
        self.complete()
        needed = {path.name for path in self.folder.iterdir()} - {"older-cacert.pem"}
        self.assertEqual(len(needed), 13)
        check = self.check()
        for name in needed:
            data = self.read(name)
            (self.folder / name).unlink()
            with self.subTest(file=name):
                self.refuse("No such file", *check)
            self.write(name, b"")
            with self.subTest(empty=name):
                self.refuse("is empty", *check)
            self.write(name, data)

    def test_check_refuses_revoked_files_and_unclear_lists(self):
        self.complete()
        digest = sha(self.read("cacert.pem"))
        for revoked in ([digest], ["0" * 64, digest], [digest, "--revoked", "0" * 64], [digest.upper()],
                        ["none", "0" * 64], [""]):
            with self.subTest(revoked=revoked):
                self.refuse("invalid or revoked artifact", *self.check(revoked=revoked))
        self.refuse("invalid independent review authorities", *self.check(active="0" * 63))
        self.refuse(SIZE_AND_HASH_RULE, *self.check(revoked=["0" * 64]))

    def test_review_rules_refuse_changes_after_the_size_and_hash_rule(self):
        self.complete()
        good = {path.name: path.read_bytes() for path in self.folder.iterdir()}
        baseline = one_line({**json.loads(good["baseline.json"]), "roots": [pin(self.kept)]})

        def signed(role, data, signer):
            return {f"{role}.json": data, f"{role}.sig": self.keys[signer].sign(data)}

        review = json.loads(good["review.json"])
        for files, expected in (
                ({"baseline.json": baseline}, "invalid authenticated evidence"),
                (signed("baseline", baseline, "publisher"), "stale or mismatched review"),
                (signed("baseline", good["baseline.json"], "reviewer"), "invalid authenticated evidence"),
                (signed("review", good["review.json"], "publisher"), "invalid authenticated evidence"),
                (signed("review", good["baseline.json"], "reviewer"), "invalid authenticated evidence"),
                (signed("review", one_line({k: v for k, v in review.items() if k != "deny_der"}), "reviewer"),
                 "invalid authenticated evidence"),
                (signed("review", one_line({**review, "anchors": review["anchors"][:1]}), "reviewer"),
                 "certificate inventory differs"),
                (signed("review", one_line({**review, "added": []}), "reviewer"), "incorrect reviewed inventory delta"),
                ({"known-bad.pem": good["known-bad.pem"] + b"\n"}, "stale or mismatched review"),
                ({"cacert.pem": made_up.pem(self.kept)}, "certificate inventory differs")):
            with self.subTest(files=sorted(files), expected=expected):
                for name, data in files.items():
                    self.write(name, data)
                with self.assertRaisesRegex(ca.Denied, expected):
                    self.review_rules()
                for name in files:
                    self.write(name, good[name])
        self.assertEqual(self.review_rules(), self.times["reviewed_at"])

    def test_the_printed_window_is_the_one_the_rules_use(self):
        self.complete()
        text = self.succeed("show", self.folder / "review.json")
        # The advisory check is the first limit to pass here: it may be at most one day old.
        first, last = self.times["reviewed_at"], self.times["advisory_checked_at"] + 86400
        self.assertIn(f"from {utc(first)} to {utc(last)}.", text)
        for now in (first, last):
            self.assertEqual(self.review_rules(now), first)
        for now in (first - 1, last + 1, self.times["expires_at"]):
            with self.subTest(offset=now - first), self.assertRaisesRegex(ca.Denied, "expired review metadata"):
                self.review_rules(now)

    def test_only_the_final_state_is_a_pass(self):
        """The result is a stand-in here. This tests the exit status only, not the check itself."""
        self.complete()
        for state in ca.State:
            result = ca.Assessment(state, tool.SCOPE, "0" * 64, "1" * 64)
            with self.subTest(state=state), patch.object(ca, "assess_mozilla_candidate", return_value=result):
                if state is ca.State.CERTIFICATE_POLICY_REVIEWED:
                    self.assertIn("PASS: CERTIFICATE_POLICY_REVIEWED", self.succeed(*self.check()))
                else:
                    self.refuse(f"another state: {state.value}", *self.check())
        with patch.object(ca, "assess_mozilla_candidate", side_effect=RuntimeError("made-up fault")):
            self.refuse("ERROR: RuntimeError: made-up fault", *self.check(), code=2)

    def test_other_versions_are_refused(self):
        with patch.dict(tool.VERSIONS, {"cryptography": "46.0.5"}):
            self.refuse("this tool needs", "hashes", self.folder / "cacert.pem")

    def test_the_real_program_with_the_real_pins(self):
        self.complete()

        def program(*arguments):
            return subprocess.run([sys.executable, "-I", "-B", str(HERE / "ca_records.py"), *map(str, arguments)],
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        refused = program(*self.check())
        self.assertEqual(refused.returncode, 1, refused.stderr)
        self.assertIn(SIZE_AND_HASH_RULE, refused.stderr)
        self.assertNotIn("PASS", refused.stdout + refused.stderr)
        packed = program("pack-known-bad", self.bad_folder, self.folder / "other.pem")
        self.assertEqual(packed.returncode, 1, packed.stderr)
        self.assertIn("not exactly the 20 pinned", packed.stderr)
        self.assertEqual(program("--help").returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
