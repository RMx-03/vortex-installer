"""Offline evidence verifier. The only provisioned authority type is synthetic.

Assessment is descriptive. No state object is accepted as a production capability.
Pinned native clients, independently authenticated historical chains, production
trust provisioning and a separate execution authorization remain external gates.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import ssl
import stat
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, SignatureAlgorithmOID


PUBLIC_SOURCE = "85cbe8f9bfc192792c97bc6b4669c7b106b47212"
TRUST_DECISION = "9cbdb7d891d73c908c21412ce6e6987962e3e76dd7705b8744df0ab6a47f68d3"
DISTRUST_DECISION = "ce6a491b44f0a554cad476961a862e548b3e2b4a51370ffe510adb5d71771375"
# Exact reviewed DER/SPKI identities: self-signature/serial compatibility only.
# These pins never grant publisher authority or native issued-path TLS policy.
_LEGACY_SHA1_ANCHORS = {
    ("5c58468d55f58e497e743982d2b50010b6d165374acf83a7d4a32db768c4408e", "aa2630a7b617b04d0a294bab7a8caaa5016e6dbe604837a83a85719fab667eb5"): 2048,
    ("bfd88fe1101c41ae3e801bf8be56350ee9bad1a6b9bd515edc5c6d5b8711ac44", "92c46879626ef2cc1ecea50c72fb5e385844095f21cbf3b283cb82e6b9fc6a58"): 2048,
    ("9a6ec012e1a7da9dbe34194d478ad7c0db1822fb071df12981496ed104384113", "05570ae6eb0fceb4210e6db79486b7094caf200401e149b6677441b5f25e449b"): 4096,
}
_ZERO_SERIAL_ANCHORS = frozenset({
    ("45140b3247eb9cc8c5b4f0d7b53091f73292089e6e5a63e2749dd3aca9198eda", "2a8f2d8af0eb123898f74c866ac3fa669054e23c17bc7a95bd0234192dc635d0"),
    ("2ce1cb0bf9d2f9e102993fbe215152c3b2dd0cabde1c68e5319b839154dbb7f5", "808d68b3fab4884a5f971ace7d10550d7a95a163774f3ec36afffb213fbe4c74"),
    ("568d6905a2c88708a4b3025190edcfedb1974a606a13c6e5290fcb2ae63edab5", "2b071c59a0a0ae76b0eadb2bad23bad4580b69c3601b630c2eaf0613afa83f92"),
    ("513b2cecb810d4cde5dd85391adfc6c2dd60d87bb736d2b521484aa47a0ebef6", "3380709af3b096be3cc2a40548142c0a520028db09e2cb77ae2206616ab6cbb4"),
    ("a040929a02ce53b4acf4f2ffc6981ce4496f755e6d45fe0b2a692bcd52523f36", "50cc86ba96db3263c79a43ead07553d9f56659e6907e72d8c026637a1cdc85dc"),
    ("44b545aa8a25e65a73ca15dc27fc36d24c1cb9953a066539b11582dc487b4833", "bb52086d0639e8db332775ac8f4e8435d92ceb00f4e24f28fc0eabe240772e80"),
})

MAX_BYTES = 1024 * 1024
MAX_CERTS = 256
DIGEST = re.compile(r"[0-9a-f]{64}")
SCOPE = "synthetic-fixture"
BEGIN = b"-----BEGIN CERTIFICATE-----"
END = b"-----END CERTIFICATE-----"

# Reviewed incident DER encodings and key identities, including AAA cross-signing.
@dataclass(frozen=True)
class IncidentPolicy:
    """Independently configured root DERs and (SPKI, original DER, cross DER) triples."""
    roots: frozenset[str]
    pairs: tuple[tuple[str, str, str], ...]


MOZILLA_INCIDENT = IncidentPolicy(
    frozenset({
        "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
        "7dd78d5f4f13459a83dff9abbba62edbaf6f2d102bf257fd712f4d9f2746ed8d",
        "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4",
        "f2edaaff3d9b701fb4d14c9f285f8c0bad90fc3bcc1fa07d47f4718edaba34a5",
    }),
    (
        ("e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
         "e7568fe6e12331f4fd7de61da4c7559d0f8eb192a218d4741a3ba75184333838",
         "579480aea166290bd3c643589e795fc0d0e54e86505d180f1dff99efd3199512"),
        ("43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
         "98b896625c0c230adeec3eb2cf6aad5001ecf9156a68644e82374ce5833bc25b",
         "5f1ded4dd590af74631290cf073b122a2aac6a1fa479778a0bd43579bd832699"),
        ("ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
         "42c4accd12c4f59597925e1a08a7a90102608543809308d50ec427e118ba1493",
         "45a883f349aedfd5f3a649b5498ffb121712ba8b448f3f2a91dbc5a766fcddbe"),
        ("5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
         "432ec25f0d28de9006d97bf752f17bbb2cd41f669933fcb072d9a1148d0261f3",
         "fd9d5c2dbbd4995ab69b8d50c439d9527b00529199c2fd01b2174eb58f07021f"),
        ("63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
         "cb6e15165ac802e9b3f993f16c25d41f4e81c21ebde71ae1b012ac00bf9c7c3f",
         "7485b51c0ed192878fa1d2f948fb529ae1842cc5086c4b67f7be5b2039de9489"),
        ("49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
         "0164d7ceae5bb909c272af151ff44b1177ae9b47d9424b94f1d9558c30934d19",
         "62b7f9868263f72f6911fc78ceaf72c1979158b7368bf648683bb2aa39b02e72"),
        ("ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
         "9e39de2881273acc225a149c72ba3e0f51424963669ab633ee1dc7df5db067b4",
         "a496e23ac0cab8155fc9b117b97eae368efcbb9041aec8804d5a308d2d01c2d8"),
        ("92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
         "4b2460a466f95fd40113bcdcca2ceb29b3b093921de45474da7df48874c630b1",
         "84112972b8e59d14560ae7e7119654474aad119990cf3722bfc1e3b91615e1fd"),
    ),
)
DISTRUST_DER = MOZILLA_INCIDENT.roots | frozenset(
    der for _, original, cross in MOZILLA_INCIDENT.pairs for der in (original, cross))
DISTRUST_SPKI = frozenset({
    "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782",
    "c619e4780ed8e0abeda24ad732567de4383a7ea941338f6d1a7d1b49ac792fe9",
    "bd153ed7b0434f6886b17bce8bbe84ed340c7132d702a8f4fa318f756ecbd6f3",
}) | frozenset(key for key, _, _ in MOZILLA_INCIDENT.pairs)


class Denied(ValueError):
    """Evidence cannot be used for this decision."""


class State(Enum):
    CANDIDATE = "CANDIDATE"
    BYTE_VERIFIED = "BYTE_VERIFIED"
    PROVENANCE_VERIFIED = "PROVENANCE_VERIFIED"
    CERTIFICATE_POLICY_REVIEWED = "CERTIFICATE_POLICY_REVIEWED"
    CLIENT_TESTED = "CLIENT_TESTED"
    EXECUTION_APPROVED = "EXECUTION_APPROVED"


@dataclass(frozen=True)
class Signed:
    payload: bytes
    signature: bytes


@dataclass(frozen=True)
class FixtureAuthority:
    """Generated fixture keys have no authority for native or production use."""
    publisher_key: bytes
    identity_key: bytes
    reviewer_key: bytes
    active_review_sha256: str
    revoked_artifacts: frozenset[str] = frozenset()
    client_key: bytes | None = None
    client_executable_sha256: str | None = None
    active_client_sha256: str | None = None
    incident: IncidentPolicy | None = None


@dataclass(frozen=True)
class PassiveAuthority:
    """Keys supplied by an independent passive reviewer. No execution authority."""
    publisher_key: bytes
    identity_key: bytes
    reviewer_key: bytes
    active_review_sha256: str
    revoked_artifacts: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Evidence:
    identity: Signed | None = None
    provenance: Signed | None = None
    baseline: Signed | None = None
    review: Signed | None = None
    corpus: bytes = b""
    client: Signed | None = None


@dataclass(frozen=True)
class Assessment:
    state: State
    scope: str
    artifact_sha256: str
    review_sha256: str | None = None
    client_scope: str | None = None


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _require(condition, message):
    if not condition:
        raise Denied(message)


def _digest(value):
    return type(value) is str and DIGEST.fullmatch(value) is not None


def _pins(values):
    _require(type(values) is list and len(values) <= MAX_CERTS and all(_digest(v) for v in values),
             "invalid fingerprint inventory")
    _require(sorted(set(values)) == values, "ambiguous fingerprint inventory")
    return set(values)


def _signed(record, key, role, fields):
    _require(type(record) is Signed and type(record.payload) is bytes and 0 < len(record.payload) <= MAX_BYTES
             and type(record.signature) is bytes and len(record.signature) == 64, "invalid signed record")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(record.signature, record.payload)
        data = json.loads(record.payload)
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        _require(canonical == record.payload and type(data) is dict and data.keys() == fields | {"role"}
                 and data["role"] == role, "ambiguous or unexpected signed record")
        return data
    except (InvalidSignature, ValueError, RecursionError, TypeError) as exc:
        raise Denied("invalid authenticated evidence") from exc


def _origin(source, scope, *, candidate):
    if scope == "passive-mozilla-candidate":
        _require(type(source) is dict and source.keys() == {"repository", "path", "tag", "commit", "license", "retrieval"}
                 and source["repository"] == "https://github.com/certifi/python-certifi"
                 and source["path"] == "certifi/cacert.pem" and source["license"] == "MPL-2.0"
                 and source["retrieval"] == "independently-authenticated-release"
                 and type(source["commit"]) is str and re.fullmatch("[0-9a-f]{40}", source["commit"])
                 and type(source["tag"]) is str and re.fullmatch(r"[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}", source["tag"]),
                 "invalid Mozilla-derived source")
        if candidate:
            _require(source["tag"] == "2026.10.23", "unreviewed upstream release")
        return

    _require(type(source) is dict and source.keys() == {"repository", "path", "tag", "commit", "license", "retrieval"}
             and source["repository"] == "https://fixture.invalid/mozilla-derived"
             and source["path"] == "trust/roots.pem" and source["license"] == "MPL-2.0"
             and source["retrieval"] == "offline-fixture" and type(source["commit"]) is str
             and re.fullmatch("[0-9a-f]{40}", source["commit"]) and type(source["tag"]) is str
             and re.fullmatch(r"synthetic-[0-9]{1,12}", source["tag"]), "invalid fixture source")


def _certificates(data):
    _require(type(data) is bytes and 0 < len(data) <= MAX_BYTES and data.isascii(), "invalid PEM bytes")
    certs = []
    block = None
    try:
        for line in data.split(b"\n"):
            line = line.removesuffix(b"\r")
            if block is None:
                if not line.strip() or line.startswith(b"#"):
                    continue
                _require(line == BEGIN, "unexpected material in PEM")
                block = []
            elif line == END:
                der = base64.b64decode(b"".join(block), validate=True)
                cert = x509.load_der_x509_certificate(der)
                _require(cert.public_bytes(serialization.Encoding.DER) == der, "ambiguous certificate DER")
                certs.append(cert)
                _require(len(certs) <= MAX_CERTS, "certificate count exceeds budget")
                block = None
            else:
                _require(0 < len(line) <= 1024 and len(block) < 1024, "invalid PEM block")
                block.append(line)
        _require(block is None and certs, "missing or truncated certificate")
        return certs
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise Denied("invalid PEM certificate artifact") from exc


def _extension(cert, kind):
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None


def certificate_identity(cert):
    """Inventory fields derive from parsed certificate bytes; DER binds all extensions."""
    basic = _extension(cert, x509.BasicConstraints)
    usage = _extension(cert, x509.KeyUsage)
    eku = _extension(cert, x509.ExtendedKeyUsage)
    key_der = cert.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
    return dict(der=cert.fingerprint(hashes.SHA256()).hex(), spki=_sha(key_der),
                subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
                serial=str(cert.serial_number), not_before=cert.not_valid_before_utc.isoformat(),
                not_after=cert.not_valid_after_utc.isoformat(), ca=basic.ca if basic else False,
                key_cert_sign=usage.key_cert_sign if usage else None,
                eku=sorted(oid.dotted_string for oid in eku) if eku is not None else None)


def _verify_self_signature(cert: x509.Certificate, *, scope: str) -> None:
    """Verify only an anchor/corpus self-signature, never an issued TLS path.

    The library rejects three otherwise valid legacy self-signature algorithms.
    DER/SPKI pins bind the exception before primitive verification. Incident
    roots are a separate reject-only corpus scope, not additional trust anchors.
    """
    _require(scope in {"reviewed-anchor", "incident-root"}, "unapproved self-signature scope")
    if cert.signature_algorithm_oid != SignatureAlgorithmOID.RSA_WITH_SHA1:
        cert.verify_directly_issued_by(cert)
        return
    public = cert.public_key()
    identity = (cert.fingerprint(hashes.SHA256()).hex(), _sha(public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)))
    _require(cert.issuer == cert.subject and isinstance(public, rsa.RSAPublicKey)
             and isinstance(cert.signature_algorithm_parameters, padding.PKCS1v15)
             and isinstance(cert.signature_hash_algorithm, hashes.SHA1),
             "ineligible legacy self-signature")
    if scope == "reviewed-anchor":
        bits = _LEGACY_SHA1_ANCHORS.get(identity)
        _require(bits is not None and public.key_size == bits, "unreviewed legacy self-signature")
    else:
        _require(identity[0] in MOZILLA_INCIDENT.roots and identity[1] in DISTRUST_SPKI,
                 "unreviewed incident self-signature")
    # A matching pin is not a signature check; invalid signatures must propagate.
    public.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA1())


def _anchors(certs, now):
    rows = []
    subjects, keys = set(), set()
    at = datetime.fromtimestamp(now, timezone.utc)
    for cert in certs:
        row = certificate_identity(cert)
        _require((cert.serial_number > 0 or (cert.serial_number == 0
                     and (row["der"], row["spki"]) in _ZERO_SERIAL_ANCHORS))
                 and row["ca"] and row["key_cert_sign"] is not False and cert.subject == cert.issuer
                 and cert.not_valid_before_utc <= at < cert.not_valid_after_utc
                 and (row["eku"] is None or ExtendedKeyUsageOID.SERVER_AUTH.dotted_string in row["eku"]),
                 "ineligible server trust anchor")
        _require(not any(ext.critical and isinstance(ext.value, x509.UnrecognizedExtension)
                         for ext in cert.extensions), "unsupported critical extension")
        # Name equality is only a precondition; verify the actual self-signature.
        _verify_self_signature(cert, scope="reviewed-anchor")
        _require(cert.subject not in subjects and row["spki"] not in keys, "duplicate subject or public key")
        subjects.add(cert.subject)
        keys.add(row["spki"])
        rows.append(row)
    return sorted(rows, key=lambda row: row["der"])


def _signed_with_key(child, key):
    """Reject-only signature test independent of an issuer DN encoding.

    Use the certificate's decoded algorithm/parameters, including PSS. Do not
    use this predicate to authorize an issuer, an anchor or a TLS path.
    """
    params = child.signature_algorithm_parameters
    algorithm = child.signature_hash_algorithm
    signed, data = child.signature, child.tbs_certificate_bytes
    try:
        if isinstance(params, padding.AsymmetricPadding):
            if not isinstance(key, rsa.RSAPublicKey):
                return False
            key.verify(signed, data, params, algorithm)
        elif isinstance(params, ec.ECDSA):
            if not isinstance(key, ec.EllipticCurvePublicKey):
                return False
            key.verify(signed, data, params)
        elif child.signature_algorithm_oid == SignatureAlgorithmOID.ED25519:
            if not isinstance(key, ed25519.Ed25519PublicKey):
                return False
            key.verify(signed, data)
        elif child.signature_algorithm_oid == SignatureAlgorithmOID.ED448:
            if not isinstance(key, ed448.Ed448PublicKey):
                return False
            key.verify(signed, data)
        elif child.signature_algorithm_oid in {
                SignatureAlgorithmOID.DSA_WITH_SHA1, SignatureAlgorithmOID.DSA_WITH_SHA224,
                SignatureAlgorithmOID.DSA_WITH_SHA256, SignatureAlgorithmOID.DSA_WITH_SHA384,
                SignatureAlgorithmOID.DSA_WITH_SHA512}:
            if not isinstance(key, dsa.DSAPublicKey):
                return False
            key.verify(signed, data, algorithm)
        else:
            raise Denied("unsupported negative-corpus signature algorithm")
        return True
    except InvalidSignature:
        return False


def _reject_distrusted_routes(anchors, corpus, denied_der, denied_spki):
    """Conservative issuer-exclusion graph; never grants path trust.

    BC, EKU and historic validity cannot excuse a route here. Edges require the
    library's issuer-signature check. Equivalent keys cover alternate encodings.
    Full historical path building and native rejection stay separate gates.
    """
    by_key, public_keys = {}, {}
    anchor_keys = set()
    seen_der = set()
    tainted = set(denied_spki)
    for cert, anchor in [(c, True) for c in anchors] + [(c, False) for c in corpus]:
        row = certificate_identity(cert)
        if anchor:
            anchor_keys.add(row["spki"])
        if row["der"] in denied_der:
            tainted.add(row["spki"])
        if row["der"] in seen_der:
            continue
        seen_der.add(row["der"])
        by_key.setdefault(row["spki"], []).append(cert)
        public_keys.setdefault(row["spki"], cert.public_key())
    pending = list(tainted)
    checks = 0
    while pending:
        current = pending.pop()
        _require(current not in anchor_keys, "distrusted certificate or signing route reaches trust anchor")
        for child in by_key.get(current, ()):
            for issuer_key, public_key in public_keys.items():
                if issuer_key in tainted:
                    continue
                checks += 1
                _require(checks <= 8192, "issuer graph exceeds verification budget")
                if _signed_with_key(child, public_key):
                    tainted.add(issuer_key)
                    pending.append(issuer_key)


def _incident_coverage(policy, corpus, rows):
    """Check evidence of known issuer relationships, without granting path trust."""
    _require(type(policy) is IncidentPolicy and type(policy.roots) is frozenset
             and 2 <= len(policy.roots) <= 16 and all(_digest(der) for der in policy.roots)
             and type(policy.pairs) is tuple and 1 <= len(policy.pairs) <= 32,
             "independent incident policy missing")
    by_der = {row["der"]: (cert, row) for cert, row in zip(corpus, rows)}
    _require(policy.roots <= by_der.keys(), "incident signing root omitted")
    roots = [by_der[der][0] for der in policy.roots]
    denied_keys = {by_der[der][1]["spki"] for der in policy.roots}
    _require(len(denied_keys) == len(roots), "ambiguous incident roots")
    for root in roots:
        _require(by_der[root.fingerprint(hashes.SHA256()).hex()][1]["ca"], "incident root is not a CA")
        _verify_self_signature(root, scope="incident-root")
    seen = set(policy.roots)
    for pair in policy.pairs:
        _require(type(pair) is tuple and len(pair) == 3 and all(_digest(v) for v in pair),
                 "invalid incident pair")
        key, original, cross = pair
        _require(key not in denied_keys and original != cross and not {original, cross} & seen
                 and {original, cross} <= by_der.keys(), "unresolved incident encoding")
        seen.update((original, cross))
        denied_keys.add(key)
        for der in (original, cross):
            cert, row = by_der[der]
            _require(row["spki"] == key and row["ca"], "incorrect incident key")
            # Require library-verified direct linkage to an independently pinned
            # signer. An unaccounted historical bridge fails closed for review.
            for root in roots:
                try:
                    cert.verify_directly_issued_by(root)
                    break
                except (ValueError, InvalidSignature):
                    continue
            else:
                raise Denied("incident signer not independently accounted for")
    return denied_keys


def incident_policy_sha256(policy):
    """Bind the exact independently selected incident policy to signed evidence."""
    _require(type(policy) is IncidentPolicy and type(policy.roots) is frozenset
             and type(policy.pairs) is tuple, "independent incident policy missing")
    _require(all(_digest(value) for value in policy.roots)
             and all(type(pair) is tuple and len(pair)==3 and all(_digest(value) for value in pair)
                     for pair in policy.pairs), "invalid incident policy")
    value={"roots":sorted(policy.roots),"pairs":[list(pair) for pair in policy.pairs]}
    return _sha(json.dumps(value,sort_keys=True,separators=(",",":")).encode("ascii"))


def _check_review(pem, evidence, authority, identity, now, scope, incident):
    origin = identity["origin"]
    old = _signed(evidence.baseline, authority.publisher_key, "baseline", {"roots", "origin"})
    _origin(old["origin"], scope, candidate=False)
    _require(old["origin"]["commit"] != origin["commit"] and old["origin"]["tag"] != origin["tag"],
             "identical baseline and candidate release")
    previous = _pins(old["roots"])
    _require(scope == SCOPE or previous, "missing prior production inventory")
    expected = dict(identity_sha256=_sha(evidence.identity.payload),
                    provenance_sha256=_sha(evidence.provenance.payload),
                    baseline_sha256=_sha(evidence.baseline.payload), corpus_sha256=_sha(evidence.corpus),
                    decision_sha256=TRUST_DECISION, distrust_sha256=DISTRUST_DECISION,
                    incident_policy_sha256=incident_policy_sha256(incident))
    dates = {"reviewed_at", "expires_at", "advisory_checked_at", "upstream_reviewed_at"}
    fields = expected.keys() | dates | {"anchors", "added", "removed", "deny_der", "deny_spki"}
    review = _signed(evidence.review, authority.reviewer_key, "review", fields)
    _require(_sha(evidence.review.payload) == authority.active_review_sha256
             and all(review[k] == v for k, v in expected.items()), "stale or mismatched review")
    _require(all(type(review[k]) is int for k in dates)
             and review["reviewed_at"] <= now < review["expires_at"] <= review["reviewed_at"] + 7*86400
             and now-86400 <= review["advisory_checked_at"] <= now
             and now-30*86400 <= review["upstream_reviewed_at"] <= now, "expired review metadata")
    denied_der = DISTRUST_DER | _pins(review["deny_der"])
    denied_spki = DISTRUST_SPKI | _pins(review["deny_spki"])
    certs = _certificates(pem)
    rows = _anchors(certs, now)
    # JSON identity comparison must distinguish integer 1 from boolean true.
    _require(json.dumps(review["anchors"], sort_keys=True) == json.dumps(rows, sort_keys=True),
             "certificate inventory differs from signed review")
    current = {row["der"] for row in rows}
    _require(_pins(review["added"]) == current - previous and _pins(review["removed"]) == previous - current,
             "incorrect reviewed inventory delta")
    corpus = _certificates(evidence.corpus) if evidence.corpus else []
    corpus_rows = [certificate_identity(c) for c in corpus]
    actual_der = [row["der"] for row in corpus_rows]
    _require(identity["corpus_sha256"] == _sha(evidence.corpus)
             and _pins(identity["corpus_der"]) == set(actual_der) and len(set(actual_der)) == len(actual_der),
             "incomplete independently pinned corpus")
    denied_spki |= _incident_coverage(incident, corpus, corpus_rows)
    if scope != SCOPE:
        historical_keys = {row["spki"] for row in corpus_rows}
        _require(DISTRUST_SPKI <= historical_keys, "missing reviewed historical key")
    available = rows + corpus_rows
    _require(set(review["deny_der"]) <= {row["der"] for row in available}
             and set(review["deny_spki"]) <= {row["spki"] for row in available},
             "fixture incident record has no matching certificate")
    _reject_distrusted_routes(certs, corpus, denied_der, denied_spki)
    return review["reviewed_at"]


def _client_observation(evidence, authority, digest, reviewed_at, now):
    # A current observation is pinned outside the supplied evidence. Stripping
    # a failed, revoked or superseded observation cannot restore an old pass.
    keys = (authority.publisher_key, authority.identity_key, authority.reviewer_key)
    _require(type(authority.client_key) is bytes and len(authority.client_key) == 32
             and authority.client_key not in keys and _digest(authority.client_executable_sha256)
             and _digest(authority.active_client_sha256), "missing independent fixture observer")
    body = _signed(evidence.client, authority.client_key, "client",
                   {"scope", "artifact_sha256", "review_sha256", "executable_sha256",
                    "observed_at", "openssl", "observations"})
    _require(_sha(evidence.client.payload) == authority.active_client_sha256
             and body["scope"] == "synthetic-python-memorybio"
             and body["artifact_sha256"] == digest and body["review_sha256"] == authority.active_review_sha256
             and body["executable_sha256"] == authority.client_executable_sha256
             and type(body["observed_at"]) is int and reviewed_at <= body["observed_at"] <= now
             and type(body["openssl"]) is str and body["openssl"].startswith("OpenSSL "),
             "incorrect client observation binding")
    obs = body["observations"]
    _require(type(obs) is dict and obs.keys() == {"approved", "wrong_san", "expired", "untrusted"}
             and obs["approved"] in ("TLSv1.2", "TLSv1.3") and obs["wrong_san"] == 62
             and obs["expired"] == 10 and obs["untrusted"] in (20, 21)
             and all(type(obs[name]) is int for name in ("wrong_san", "expired", "untrusted")),
             "missing or failed synthetic TLS expectation")
    return Assessment(State.CLIENT_TESTED, SCOPE, digest, authority.active_review_sha256, body["scope"])


def assess_artifact(pem: bytes, evidence: Evidence, authority: FixtureAuthority) -> Assessment:
    """Recompute from the bytes and current trust configuration, never a prior state."""
    _require(type(authority) is FixtureAuthority, "fixture authority required")
    return _assess(pem, evidence, authority, SCOPE, authority.incident)


def assess_mozilla_candidate(pem: bytes, evidence: Evidence, authority: PassiveAuthority) -> Assessment:
    """Descriptive review against the frozen certifi decision and supplied independent keys.

    This function accepts no TLS observations, opens no store and cannot approve execution.
    The caller must independently provision and authenticate the reviewing authorities.
    """
    _require(type(authority) is PassiveAuthority and type(evidence) is Evidence
             and evidence.client is None, "passive review requires independent authorities")
    return _assess(pem, evidence, authority, "passive-mozilla-candidate", MOZILLA_INCIDENT)


def _assess(pem, evidence, authority, scope, incident):
    _require(type(evidence) is Evidence, "unknown evidence")
    keys = (authority.publisher_key, authority.identity_key, authority.reviewer_key)
    _require(all(type(k) is bytes and len(k) == 32 for k in keys) and len(set(keys)) == 3
             and _digest(authority.active_review_sha256), "invalid independent review authorities")
    _require(type(pem) is bytes and 0 < len(pem) <= MAX_BYTES and type(evidence.corpus) is bytes
             and len(evidence.corpus) <= MAX_BYTES, "missing or oversized artifact")
    digest = _sha(pem)
    _require(type(authority.revoked_artifacts) is frozenset and all(_digest(v) for v in authority.revoked_artifacts)
             and digest not in authority.revoked_artifacts, "invalid or revoked artifact")
    has_client = scope == SCOPE and any(value is not None for value in (evidence.client, authority.client_key,
                      authority.client_executable_sha256, authority.active_client_sha256))
    if has_client:
        _require(evidence.review is not None, "current client evidence requires reviewed policy")
    if evidence.identity is None:
        _require(evidence == Evidence(), "missing approved identity")
        return Assessment(State.CANDIDATE, scope, digest)
    identity = _signed(evidence.identity, authority.identity_key, "identity",
                       {"scope", "source_head", "artifact_sha256", "size", "origin", "corpus_sha256", "corpus_der"})
    _origin(identity["origin"], scope, candidate=True)
    _require(identity["scope"] == scope and identity["source_head"] == PUBLIC_SOURCE
             and type(identity["size"]) is int and identity["size"] == len(pem)
             and identity["artifact_sha256"] == digest, "incorrect source or bytes")
    if scope != SCOPE:
        # The reviewed Git blob is additional source corroboration. The
        # independently signed whole-file SHA-256 above remains mandatory.
        git_header = b"blob " + str(len(pem)).encode("ascii") + b"\0"
        _require(len(pem) == 235863 and hashlib.sha1(git_header + pem, usedforsecurity=False).hexdigest()
                 == "7b1cc2d81b6a3ae341aeb34225a0bb03842c53c6", "changed upstream PEM bytes")
    has_review_evidence = evidence.review is not None or evidence.baseline is not None or bool(evidence.corpus)
    if evidence.provenance is None:
        _require(not has_review_evidence, "missing provenance")
        return Assessment(State.BYTE_VERIFIED, scope, digest)
    provenance = _signed(evidence.provenance, authority.publisher_key, "publisher", {"origin", "artifact_sha256", "size"})
    _require(type(provenance["size"]) is int and all(provenance[k] == identity[k] for k in ("origin", "artifact_sha256", "size")),
             "publisher evidence does not bind approved artifact")
    if not has_review_evidence:
        return Assessment(State.PROVENANCE_VERIFIED, scope, digest)
    try:
        now = int(time.time())
        reviewed_at = _check_review(pem, evidence, authority, identity, now, scope, incident)
        if has_client:
            return _client_observation(evidence, authority, digest, reviewed_at, now)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.DuplicateExtension) as exc:
        raise Denied("certificate policy verification failed") from exc
    return Assessment(State.CERTIFICATE_POLICY_REVIEWED, scope, digest, authority.active_review_sha256)


def exclusive_context(pem: bytes, evidence: Evidence, authority: FixtureAuthority, inherited_env) -> ssl.SSLContext:
    """Create a synthetic Python TLS context; no default roots, path lookups or retry."""
    _require(type(inherited_env) is dict and not inherited_env, "inherited fixture environment denied")
    # The launcher must also supply a sterile *startup* environment. This check
    # rejects currently present overrides even when the claimed mapping is empty.
    prefixes = ("SSL_", "OPENSSL_", "PIP_", "UV_", "CURL_", "REQUESTS_", "LD_", "DYLD_")
    forbidden = {"SSLKEYLOGFILE", "NETRC", "PYTHONHTTPSVERIFY", "GIT_SSL_NO_VERIFY"}
    _require(not any(k.upper().endswith("_PROXY") or k.upper().startswith(prefixes)
                     or k.upper() in forbidden for k in os.environ), "process TLS or proxy override denied")
    result = assess_artifact(pem, evidence, authority)
    _require(result.state in (State.CERTIFICATE_POLICY_REVIEWED, State.CLIENT_TESTED), "reviewed fixture roots required")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    certs = _certificates(pem)
    for cert in certs:
        ctx.load_verify_locations(cadata=cert.public_bytes(serialization.Encoding.DER))
    expected = {c.fingerprint(hashes.SHA256()).hex() for c in certs}
    _require({_sha(der) for der in ctx.get_ca_certs(binary_form=True)} == expected
             and ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED, "unexpected TLS context roots")
    return ctx


def read_immutable_pem(path: Path, expected_sha256: str) -> bytes:
    """Read a bounded read-only regular file without following any symbolic link.

    Use a new read before and after a later operation. No native launch uses
    this function in the fixture implementation.
    """
    path = Path(path)
    _require(os.name == "posix" and path.is_absolute() and path.anchor == "/" and ".." not in path.parts
             and len(path.parts) > 1 and _digest(expected_sha256), "invalid immutable file identity")
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        parent = os.open("/", directory)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, directory, dir_fd=parent)
                os.close(parent)
                parent = child
            fd = os.open(path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        finally:
            os.close(parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and not before.st_mode & 0o222
                     and before.st_uid in (0, os.geteuid()) and 0 < before.st_size <= MAX_BYTES, "unsafe PEM file")
            data = stream.read(before.st_size + 1)
            after = os.fstat(fd)
            _require((before.st_size, before.st_ctime_ns, before.st_mtime_ns) ==
                     (after.st_size, after.st_ctime_ns, after.st_mtime_ns)
                     and len(data) == before.st_size and _sha(data) == expected_sha256, "PEM readback mismatch")
            return data
    except OSError as exc:
        raise Denied("immutable file read failed") from exc


def require_execution_approval(*_args, **_kwargs):
    """No fixture or externally constructed report can enable production."""
    raise Denied("no production authority, historical-path, native-client or execution qualification")
