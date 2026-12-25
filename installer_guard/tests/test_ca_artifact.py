"""Offline CA controls; reviewed real DER inputs are parser data, never TLS trust."""
import dataclasses
import base64
import warnings
import hashlib
import json
import os
import ssl
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from installer_guard import ca_artifact as ca


def sha(data):
    return hashlib.sha256(data).hexdigest()


def key():
    return ec.generate_private_key(ec.SECP256R1())


def issue(name, subject_key, issuer=None, signer=None, *, is_ca=True, eku=None, dns=None, expired=False):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(issuer.subject if issuer is not None else subject)
               .public_key(subject_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=2))
               .not_valid_after(now + timedelta(days=-1 if expired else 7))
               .add_extension(x509.BasicConstraints(is_ca, None), critical=True))
    if dns:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    return builder.sign(signer or subject_key, hashes.SHA256())


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def pin(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def spki(cert):
    return sha(cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def signed(role, data, private_key):
    body = json.dumps({"role": role, **data}, sort_keys=True, separators=(",", ":")).encode()
    return ca.Signed(body, private_key.sign(body))


def synthetic_incident():
    primary_key, alternate_key, compromised_key = key(), key(), key()
    primary = issue("Model primary signer", primary_key)
    alternate = issue("Model alternate signer", alternate_key)
    original = issue("Model incident issuer", compromised_key, primary, primary_key)
    cross = issue("Model incident issuer", compromised_key, alternate, alternate_key)
    return primary, alternate, original, cross


def fixture(roots, *, corpus=(), forbidden_der=(), forbidden_spki=(), delta=None,
            modify_review=None, modify_source=None, artifact=None, prior=(), incident=None, incident_bytes=None):
    incident = synthetic_incident() if incident is None else incident
    corpus = tuple(corpus) + tuple(incident if incident_bytes is None else incident_bytes)
    publisher, identity_key, reviewer = [ed25519.Ed25519PrivateKey.generate() for _ in range(3)]
    artifact = b"".join(pem(cert) for cert in roots) if artifact is None else artifact
    now = int(time.time())
    origin = dict(repository="https://fixture.invalid/mozilla-derived", path="trust/roots.pem",
                  tag="synthetic-2", commit="b" * 40, license="MPL-2.0",
                  retrieval="offline-fixture")
    ident = signed("identity", dict(scope="synthetic-fixture", source_head=ca.PUBLIC_SOURCE,
                   artifact_sha256=sha(artifact), size=len(artifact), origin=origin,
                   corpus_sha256=sha(b"".join(pem(cert) for cert in corpus)),
                   corpus_der=sorted(pin(cert) for cert in corpus)), identity_key)
    source = dict(origin=origin, artifact_sha256=sha(artifact), size=len(artifact))
    if modify_source:
        source.update(modify_source)
    provenance = signed("publisher", source, publisher)
    baseline = signed("baseline", dict(origin={**origin, "commit":"a"*40, "tag":"synthetic-1"},
                      roots=sorted(pin(r) for r in prior)), publisher)
    corpus_bytes = b"".join(pem(cert) for cert in corpus)
    rows = sorted((ca.certificate_identity(r) for r in roots), key=lambda row: row["der"])
    old, new = {pin(r) for r in prior}, {pin(r) for r in roots}
    primary, alternate, original, cross = incident
    policy = ca.IncidentPolicy(frozenset({pin(primary), pin(alternate)}),
                               ((spki(original), pin(original), pin(cross)),))
    review_data = dict(identity_sha256=sha(ident.payload), provenance_sha256=sha(provenance.payload),
                       baseline_sha256=sha(baseline.payload), corpus_sha256=sha(corpus_bytes),
                       decision_sha256=ca.TRUST_DECISION, distrust_sha256=ca.DISTRUST_DECISION,
                       incident_policy_sha256=ca.incident_policy_sha256(policy),
                       reviewed_at=now-60, expires_at=now+3600, advisory_checked_at=now-60,
                       upstream_reviewed_at=now-60, anchors=rows,
                       added=sorted(new-old), removed=sorted(old-new),
                       deny_der=sorted(forbidden_der), deny_spki=sorted(forbidden_spki))
    if delta is not None:
        review_data["added"] = delta
    if modify_review:
        review_data.update(modify_review)
    review = signed("review", review_data, reviewer)
    keys = [k.public_key().public_bytes_raw() for k in (publisher, identity_key, reviewer)]
    authority = ca.FixtureAuthority(*keys, active_review_sha256=sha(review.payload))
    authority = dataclasses.replace(authority, incident=policy)
    return artifact, ca.Evidence(ident, provenance, baseline, review, corpus_bytes), authority



def reviewed_certificates(role):
    """Reviewed DER parser inputs only; never pass these real roots to SSLContext."""
    path = Path(__file__).parent / "fixtures" / "reviewed-anchor-certificates.json"
    records = json.loads(path.read_text(encoding="utf-8"))["certificates"]
    return [(row["identity"], x509.load_der_x509_certificate(
        base64.b64decode(row["der_b64"], validate=True))) for row in records if row["role"] == role]


def der_value(tag, body):
    """Encode controlled test data for serials the certificate builder rejects."""
    size = len(body)
    length = bytes([size]) if size < 128 else bytes([0x80 + (size.bit_length()+7)//8]) + size.to_bytes((size.bit_length()+7)//8, "big")
    return bytes([tag]) + length + body


def der_children(sequence):
    def end_at(data, start):
        first = data[start+1]
        width = 0 if first < 128 else first & 0x7f
        size = first if not width else int.from_bytes(data[start+2:start+2+width], "big")
        return start + 2 + width + size, start + 2 + width
    end, start = end_at(sequence, 0)
    assert sequence[0] == 0x30 and end == len(sequence)
    result = []
    while start < end:
        stop, _ = end_at(sequence, start)
        assert start < stop <= end
        result.append(sequence[start:stop])
        start = stop
    return result


def resign_fixture(cert, signer, *, serial=None, sha1=False):
    """Produce genuine signed synthetic negatives, without weakening builder APIs."""
    outer = der_children(cert.public_bytes(serialization.Encoding.DER))
    fields = der_children(outer[0])
    index = 1 if fields[0][0] == 0xa0 else 0
    if serial is not None:
        assert serial in (0, -1)
        fields[index] = der_value(2, b"\x00" if serial == 0 else b"\xff")
    if sha1:
        assert isinstance(signer, rsa.RSAPrivateKey)
        outer[1] = bytes.fromhex("300d06092a864886f70d0101050500")
        fields[index+1] = outer[1]
    tbs = der_value(0x30, b"".join(fields))
    digest = hashes.SHA1() if sha1 else hashes.SHA256()
    signature = (signer.sign(tbs, padding.PKCS1v15(), digest) if isinstance(signer, rsa.RSAPrivateKey)
                 else signer.sign(tbs, ec.ECDSA(digest)))
    return x509.load_der_x509_certificate(der_value(0x30, tbs + outer[1] + der_value(3, b"\x00" + signature)))


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.key = key()
        self.root = issue("Fixture Root", self.key)
        self.other_key = key()
        self.other = issue("Alternate fixture root", self.other_key)
        self.data, self.evidence, self.authority = fixture([self.root])

    def assessment(self, **changes):
        return ca.assess_artifact(self.data, dataclasses.replace(self.evidence, **changes), self.authority)


    def test_reviewed_legacy_anchor_self_signatures(self):
        records = reviewed_certificates("legacy-anchor")
        self.assertEqual(len(records), 3)
        for identity, cert in records:
            with self.subTest(der=identity["der"]):
                self.assertEqual(pin(cert), identity["der"])
                self.assertEqual(spki(cert), identity["spki"])
                with self.assertRaises((ValueError, UnsupportedAlgorithm)):
                    cert.verify_directly_issued_by(cert)
                try:
                    rows = ca._anchors([cert], int(time.time()))
                except (ValueError, InvalidSignature, UnsupportedAlgorithm) as error:
                    self.fail("reviewed self-signature must validate: " + type(error).__name__)
                self.assertEqual(rows[0]["der"], identity["der"])
                public = cert.public_key()
                corrupt = bytes([cert.signature[0] ^ 1]) + cert.signature[1:]
                with self.assertRaises(InvalidSignature):
                    public.verify(corrupt, cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
                der = cert.public_bytes(serialization.Encoding.DER)
                changed = x509.load_der_x509_certificate(der[:-1] + bytes([der[-1] ^ 1]))
                with self.assertRaises(ca.Denied):
                    ca._anchors([changed], int(time.time()))

    def test_unreviewed_sha1_anchor_is_rejected(self):
        signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        unknown = resign_fixture(issue("Unapproved SHA1 fixture", signer), signer, sha1=True)
        signer.public_key().verify(unknown.signature, unknown.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())
        with self.assertRaisesRegex(ca.Denied, "^unreviewed legacy self-signature$"):
            ca._anchors([unknown], int(time.time()))
        cert = reviewed_certificates("legacy-anchor")[0][1]
        with self.assertRaises(ca.Denied):
            ca._verify_self_signature(cert, scope="unapproved")
        with self.assertRaises(ca.Denied):
            ca._verify_self_signature(cert, scope="incident-root")

    def test_only_reviewed_zero_serial_anchors_are_allowed(self):
        with warnings.catch_warnings(record=True) as observed:
            warnings.simplefilter("always")
            records = reviewed_certificates("zero-serial-anchor")
            self.assertEqual(len(records), 6)
            for identity, cert in records:
                with self.subTest(der=identity["der"]):
                    rows = ca._anchors([cert], int(time.time()))
                    self.assertEqual(rows[0], identity)
                    self.assertEqual(cert.public_bytes(serialization.Encoding.DER),
                                     base64.b64decode(next(r["der_b64"] for r in json.loads(
                                         (Path(__file__).parent / "fixtures/reviewed-anchor-certificates.json").read_text(encoding="utf-8"))["certificates"]
                                         if r["identity"]["der"] == identity["der"])))
            self.assertTrue(any("serial" in str(w.message).lower() for w in observed))
            unknown = resign_fixture(self.root, self.key, serial=0)
            with self.assertRaisesRegex(ca.Denied, "^ineligible server trust anchor$"):
                ca._anchors([unknown], int(time.time()))

    def test_negative_serial_anchor_is_rejected(self):
        with warnings.catch_warnings(record=True) as observed:
            warnings.simplefilter("always")
            negative = resign_fixture(self.root, self.key, serial=-1)
            negative.verify_directly_issued_by(negative)
            with self.assertRaisesRegex(ca.Denied, "^ineligible server trust anchor$"):
                ca._anchors([negative], int(time.time()))
            self.assertTrue(observed)

    def test_incident_self_signature_support_never_grants_anchor_trust(self):
        signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        primary = resign_fixture(issue("Synthetic incident root", signer), signer, sha1=True)
        alternate_key, compromised_key = key(), key()
        alternate = issue("Synthetic alternate", alternate_key)
        original = issue("Synthetic denied issuer", compromised_key, primary, signer)
        cross = issue("Synthetic denied issuer", compromised_key, alternate, alternate_key)
        incident = (primary, alternate, original, cross)
        policy = ca.IncidentPolicy(frozenset({pin(primary), pin(alternate)}),
                                  ((spki(original), pin(original), pin(cross)),))
        # The fixture substitutes a known pin only in the reject-only policy.
        with patch.object(ca, "MOZILLA_INCIDENT", policy), patch.object(
                ca, "DISTRUST_SPKI", ca.DISTRUST_SPKI | frozenset({spki(primary)})):
            ca._verify_self_signature(primary, scope="incident-root")
            self.assertEqual(ca.assess_artifact(*fixture([self.root], incident=incident)).state,
                             ca.State.CERTIFICATE_POLICY_REVIEWED)
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([primary], incident=incident))
            with self.assertRaises(ca.Denied):
                ca._verify_self_signature(primary, scope="reviewed-anchor")
        with self.assertRaises(ca.Denied):
            ca._verify_self_signature(primary, scope="incident-root")

    def test_anchor_policy_digest_invalidates_old_signed_reviews(self):
        stale = fixture([self.root], modify_review={
            "decision_sha256": "6d80db981f796ac673fe5e0cb9d4f8cbb17a1061b94973e2731696524185a8f6"})
        with self.assertRaises(ca.Denied):
            ca.assess_artifact(*stale)
        with patch.object(ca, "PUBLIC_SOURCE", "21a46400f2ae00242b50793ee195b55df9a498a1"):
            old_source = fixture([self.root])
        with self.assertRaises(ca.Denied):
            ca.assess_artifact(*old_source)
        self.assertEqual(ca.assess_artifact(*fixture([self.root])).state, ca.State.CERTIFICATE_POLICY_REVIEWED)
        for data, evidence, authority in [fixture([self.root], modify_review={"corpus_sha256": "0"*64}),
                                          fixture([self.root], modify_source={"artifact_sha256": "0"*64})]:
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(data, evidence, authority)

    def test_legacy_compatibility_preserves_all_other_anchor_checks(self):
        cert = reviewed_certificates("legacy-anchor")[0][1]
        with patch.object(ca.ssl, "SSLContext", side_effect=AssertionError("real roots are parser data only")):
            for at in (cert.not_valid_before_utc.timestamp()-1, cert.not_valid_after_utc.timestamp()):
                with self.subTest(at=at), self.assertRaises(ca.Denied):
                    ca._anchors([cert], at)
            with self.assertRaises(ca.Denied):
                ca._anchors([cert, cert], int(time.time()))
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateBuilder().subject_name(self.root.subject).issuer_name(self.root.subject)
                   .public_key(self.key.public_key()).serial_number(7).not_valid_before(now-timedelta(days=1))
                   .not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(True, None), True))
        invalid = [issue("not CA", key(), is_ca=False), issue("expired", key(), expired=True),
                   issue("code signing only", key(), eku=ExtendedKeyUsageOID.CODE_SIGNING),
                   builder.add_extension(x509.KeyUsage(False, False, False, False, False, False, False, None, None), True).sign(self.key, hashes.SHA256()),
                   builder.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5"), b"fixture"), True).sign(self.key, hashes.SHA256())]
        for candidate in invalid:
            with self.subTest(der=pin(candidate)), self.assertRaises(ca.Denied):
                ca._anchors([candidate], int(time.time()))
        with self.assertRaises(ca.Denied):
            ca.require_execution_approval(ca.Assessment(ca.State.CERTIFICATE_POLICY_REVIEWED, "passive-mozilla-candidate", "a"*64))

    def test_ordered_evidence_and_external_native_gates(self):
        self.assertEqual(self.assessment(identity=None, provenance=None, baseline=None, review=None, corpus=b"").state,
                         ca.State.CANDIDATE)
        self.assertEqual(self.assessment(provenance=None, baseline=None, review=None, corpus=b"").state, ca.State.BYTE_VERIFIED)
        self.assertEqual(self.assessment(baseline=None, review=None, corpus=b"").state, ca.State.PROVENANCE_VERIFIED)
        result = self.assessment()
        self.assertEqual(result.state, ca.State.CERTIFICATE_POLICY_REVIEWED)
        self.assertEqual(result.scope, "synthetic-fixture")
        self.assertEqual(result.artifact_sha256, sha(self.data))
        self.assertEqual(result.review_sha256, self.authority.active_review_sha256)
        for state in (ca.State.CLIENT_TESTED, ca.State.EXECUTION_APPROVED):
            with self.assertRaises(ca.Denied):
                ca.require_execution_approval(dataclasses.replace(result, state=state))

    def test_hash_truncation_and_missing_dependencies(self):
        for data in (self.data[:-1], self.data + b"\n"):
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(data, self.evidence, self.authority)
        for field in ("provenance", "baseline", "identity"):
            with self.assertRaises(ca.Denied):
                self.assessment(**{field: None})

    def test_signature_roles_rollback_revocation_and_binding(self):
        for name in ("identity", "provenance", "baseline", "review"):
            record = getattr(self.evidence, name)
            with self.assertRaises(ca.Denied):
                self.assessment(**{name:dataclasses.replace(record, signature=b"\x00"*64)})
        for fields in (dict(active_review_sha256="0"*64), dict(revoked_artifacts=frozenset({sha(self.data)})),
                       dict(reviewer_key=self.authority.identity_key)):
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(self.data, self.evidence, dataclasses.replace(self.authority, **fields))
        with self.assertRaises(ca.Denied):
            ca.assess_artifact(*fixture([self.root], modify_source={"artifact_sha256":"0"*64}))
        with self.assertRaises(ca.Denied):
            self.assessment(corpus=pem(self.other))

    def test_changed_inventory_and_delta(self):
        for fields in (dict(anchors=[ca.certificate_identity(self.other)]), dict(removed=[pin(self.other)]),
                       dict(added=[]), dict(decision_sha256="0"*64)):
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([self.root], modify_review=fields))
        self.assertEqual(ca.assess_artifact(*fixture([self.root], prior=[self.other])).state,
                         ca.State.CERTIFICATE_POLICY_REVIEWED)

    def test_freshness(self):
        now = int(time.time())
        for fields in (dict(expires_at=now-1), dict(expires_at=now+8*86400),
                       dict(advisory_checked_at=now-86401), dict(upstream_reviewed_at=now-32*86400),
                       dict(reviewed_at=now+300)):
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([self.root], modify_review=fields))

    def test_root_distrust_reissue_and_subject_collision(self):
        same_key = issue("Reissued root", self.key)
        collision = issue("Fixture Root", self.other_key)
        for anchors, kw in [([self.root], dict(forbidden_der=[pin(self.root)])),
                            ([same_key], dict(forbidden_spki=[spki(self.root)])),
                            ([self.root, collision], {}), ([self.root, same_key], {}),
                            ([self.root, self.root], {})]:
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture(anchors, **kw))

    def test_intermediate_cross_signed_and_forged_same_subject_are_never_anchors(self):
        inter_key = key()
        original = issue("Compromised intermediate", inter_key, self.root, self.key)
        cross = issue("Compromised intermediate", inter_key, self.other, self.other_key)
        forged = issue("Fixture Root", self.key, signer=self.other_key)
        for cert in (original, cross, forged, issue("Leaf", key(), is_ca=False),
                     issue("CS", key(), eku=ExtendedKeyUsageOID.CODE_SIGNING)):
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([cert]))
        for corpus in ([original], [cross], [original, cross]):
            anchor = self.root if corpus == [original] else self.other
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([anchor], corpus=corpus, forbidden_spki=[spki(original)]))

    def test_transitive_signer_and_subject_only_false_match(self):
        bridge_key = key()
        bridge = issue("bridge", bridge_key, self.root, self.key)
        compromised = issue("denied", key(), bridge, bridge_key)
        with self.assertRaises(ca.Denied):
            ca.assess_artifact(*fixture([self.root], corpus=[bridge, compromised],
                                       forbidden_der=[pin(compromised)]))
        same_name_different_key = issue("Fixture Root", self.other_key)
        correct = ca.assess_artifact(*fixture([same_name_different_key], corpus=[bridge, compromised],
                                          forbidden_der=[pin(compromised)]))
        self.assertEqual(correct.state, ca.State.CERTIFICATE_POLICY_REVIEWED)

    def test_independent_incident_requires_both_encodings_and_signing_roots(self):
        primary, alternate, original, cross = synthetic_incident()
        corpus = (primary, alternate, original, cross)
        for omitted in corpus:
            supplied = tuple(cert for cert in corpus if cert is not omitted)
            with self.subTest(omitted=pin(omitted)), self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([self.root], incident=corpus, incident_bytes=supplied))
        for dangerous in corpus[:2]:
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([dangerous], incident=corpus))
        self.assertEqual(ca.assess_artifact(*fixture([self.root], incident=corpus)).state,
                         ca.State.CERTIFICATE_POLICY_REVIEWED)

    def test_independent_incident_rejects_undeclared_signer_or_mismatched_key(self):
        primary, alternate, original, cross = synthetic_incident()
        for substitute in (issue("Wrong key", key(), self.other, self.other_key),
                           issue("Unrelated self signer", key())):
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([self.root], incident=(primary, alternate, original, substitute)))

    def test_mozilla_passive_review_requires_separate_provenance_and_historical_corpus(self):
        with self.assertRaises(ca.Denied):
            ca.assess_mozilla_candidate(self.data, self.evidence, self.authority)
        self.assertEqual(len(ca.MOZILLA_INCIDENT.roots), 4)
        self.assertEqual(len(ca.MOZILLA_INCIDENT.pairs), 8)
        original_and_cross = {der for _, original, cross in ca.MOZILLA_INCIDENT.pairs
                              for der in (original, cross)}
        self.assertEqual(original_and_cross | set(ca.MOZILLA_INCIDENT.roots), ca.DISTRUST_DER)
        self.assertEqual(len({spki for spki, _, _ in ca.MOZILLA_INCIDENT.pairs}), 8)

    def test_decision_pins(self):
        self.assertEqual(len(ca.DISTRUST_DER), 20)
        self.assertEqual(len(ca.DISTRUST_SPKI), 11)
        self.assertIn("bd153ed7b0434f6886b17bce8bbe84ed340c7132d702a8f4fa318f756ecbd6f3", ca.DISTRUST_SPKI)
        self.assertIn("e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41", ca.DISTRUST_SPKI)

    def test_strict_pem_and_trailing_data(self):
        for data in (b"", b"-----BEGIN CERTIFICATE-----\nxyz\n", self.data[:-33],
                     self.data+b"garbage\n", self.data+b"-----BEGIN PRIVATE " b"KEY-----\n"):
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(*fixture([self.root], artifact=data))

    def test_exclusive_trust_and_no_environment_or_fallback(self):
        ctx = ca.exclusive_context(self.data, self.evidence, self.authority, {})
        self.assertEqual(ctx.get_ca_certs(binary_form=True), [self.root.public_bytes(serialization.Encoding.DER)])
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        for name in ("https_proxy", "SSL_CERT_DIR", "PIP_CERT", "UV_SYSTEM_CERTS", "OPENSSL_CONF",
                     "REQUESTS_CA_BUNDLE", "SSLKEYLOGFILE", "NO_PROXY", "PIP_CONFIG_FILE", "LD_PRELOAD"):
            with self.assertRaises(ca.Denied):
                ca.exclusive_context(self.data, self.evidence, self.authority, {name:"secret"})
        with self.assertRaises(ca.Denied):
            ca.exclusive_context(b"", self.evidence, self.authority, {})
        with self.assertRaises(ca.Denied):
            ca.exclusive_context(self.data, dataclasses.replace(self.evidence, review=None), self.authority, {})

    def test_readback_requires_absolute_regular_read_only_exact_file(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "fixture.pem"
            target.write_bytes(self.data)
            target.chmod(0o400)
            self.assertEqual(ca.read_immutable_pem(target, sha(self.data)), self.data)
            alias = Path(folder) / "alias"
            alias.symlink_to(target)
            for p, digest in ((alias, sha(self.data)), (Path("relative"), sha(self.data)), (target, "0"*64)):
                with self.assertRaises(ca.Denied):
                    ca.read_immutable_pem(p, digest)
            target.chmod(0o600)
            with self.assertRaises(ca.Denied):
                ca.read_immutable_pem(target, sha(self.data))

    def test_actual_process_override_cannot_be_hidden_by_empty_argument(self):
        for name in ("https_proxy", "OPENSSL_CONF", "PIP_CONFIG_FILE", "SSL_CERT_FILE", "LD_PRELOAD"):
            with patch.dict(os.environ, {name: "fixture-only"}), self.assertRaises(ca.Denied):
                ca.exclusive_context(self.data, self.evidence, self.authority, {})

    def measured_handshakes(self):
        client = ca.exclusive_context(self.data, self.evidence, self.authority, {})
        observed = {}
        for case, issuer, signer, name, expired, failure_codes in (
                ("approved", self.root, self.key, "fixture.invalid", False, set()),
                ("wrong_san", self.root, self.key, "wrong.invalid", False, {62}),
                ("expired", self.root, self.key, "fixture.invalid", True, {10}),
                ("untrusted", self.other, self.other_key, "fixture.invalid", False, {20, 21})):
            with self.subTest(name=name, expired=expired, issuer=issuer.subject):
                leaf_key = key()
                leaf = issue("Synthetic server", leaf_key, issuer, signer, is_ca=False,
                             eku=ExtendedKeyUsageOID.SERVER_AUTH, dns=name, expired=expired)
                with tempfile.TemporaryDirectory() as folder:
                    cert_path, key_path = Path(folder)/"leaf.pem", Path(folder)/"key.pem"
                    cert_path.write_bytes(pem(leaf))
                    key_path.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
                    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    server.load_cert_chain(cert_path, key_path)
                if failure_codes:
                    with self.assertRaises(ssl.SSLCertVerificationError) as error:
                        memory_handshake(client, server)
                    self.assertIn(error.exception.verify_code, failure_codes)
                    observed[case] = error.exception.verify_code
                else:
                    observed[case] = memory_handshake(client, server)
                    self.assertIn(observed[case], ("TLSv1.2", "TLSv1.3"))
        return observed

    def test_equivalent_issuer_names_cannot_hide_a_compromised_route(self):
        equivalent_issuer = issue("fixture   root", self.key)
        inter = issue("Compromised route", key(), equivalent_issuer, self.key)
        with self.assertRaises(ca.Denied):
            ca.assess_artifact(*fixture([self.root], corpus=[inter], forbidden_spki=[spki(inter)]))

    def test_declared_additional_distrust_requires_independent_corpus_coverage(self):
        with self.assertRaises(ca.Denied):
            ca.assess_artifact(*fixture([self.root], forbidden_spki=[spki(self.other)]))

    def test_signed_measured_client_evidence_and_negative_revocation(self):
        observer = ed25519.Ed25519PrivateKey.generate()
        client_id = sha(Path(os.sys.executable).read_bytes())
        transcript = dict(scope="synthetic-python-memorybio", artifact_sha256=sha(self.data),
                          review_sha256=self.authority.active_review_sha256,
                          executable_sha256=client_id, observed_at=int(time.time()),
                          openssl=ssl.OPENSSL_VERSION, observations=self.measured_handshakes())

        def evidence_and_authority(body):
            claim = signed("client", body, observer)
            evidence = dataclasses.replace(self.evidence, client=claim)
            authority = dataclasses.replace(self.authority, client_key=observer.public_key().public_bytes_raw(),
                                            client_executable_sha256=client_id,
                                            active_client_sha256=sha(claim.payload))
            return evidence, authority

        evidence, authority = evidence_and_authority(transcript)
        observed = ca.assess_artifact(self.data, evidence, authority)
        self.assertEqual(observed.state, ca.State.CLIENT_TESTED)
        self.assertEqual(observed.scope, "synthetic-fixture")
        self.assertEqual(observed.client_scope, "synthetic-python-memorybio")
        with self.assertRaises(ca.Denied):
            ca.require_execution_approval(observed)
        with self.assertRaises(ca.Denied):
            ca.assess_artifact(self.data, self.evidence, authority)
        for mutation in (dict(observations={**transcript["observations"], "wrong_san": "TLSv1.3"}),
                         dict(review_sha256="0"*64), dict(scope="uv-0.13.10"),
                         dict(executable_sha256="0"*64), dict(observations={"approved": True})):
            changed, new_authority = evidence_and_authority({**transcript, **mutation})
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(self.data, changed, new_authority)
            with self.assertRaises(ca.Denied):
                ca.assess_artifact(self.data, evidence, new_authority)


def memory_handshake(client_ctx, server_ctx):
    """Drive the two local SSL state machines without sockets, DNS or a proxy."""
    cin, cout, sin, sout = [ssl.MemoryBIO() for _ in range(4)]
    client = client_ctx.wrap_bio(cin, cout, server_hostname="fixture.invalid")
    server = server_ctx.wrap_bio(sin, sout, server_side=True)
    for _ in range(16):
        completed = 0
        for tls, outgoing, incoming in ((client, cout, sin), (server, sout, cin)):
            try:
                tls.do_handshake()
                completed += 1
            except ssl.SSLWantReadError:
                pass
            if outgoing.pending:
                incoming.write(outgoing.read())
        if completed == 2:
            return client.version()
    raise AssertionError("bounded TLS fixture handshake did not finish")


class IncidentBindingRegression(unittest.TestCase):
    def test_changed_incident_policy_requires_a_new_signed_review(self):
        first,second=synthetic_incident(),synthetic_incident()
        data,evidence,authority=fixture([issue("Policy Binding Fixture",key())],incident=first,corpus=second)
        self.assertEqual(ca.assess_artifact(data,evidence,authority).state,ca.State.CERTIFICATE_POLICY_REVIEWED)
        primary,alternate,original,cross=second
        changed=ca.IncidentPolicy(frozenset({pin(primary),pin(alternate)}),
                                  ((spki(original),pin(original),pin(cross)),))
        with self.assertRaises(ca.Denied):
            ca.assess_artifact(data,evidence,dataclasses.replace(authority,incident=changed))
