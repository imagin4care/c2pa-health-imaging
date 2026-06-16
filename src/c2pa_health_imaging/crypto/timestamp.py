"""RFC 3161 trusted timestamp support (Time-Stamp Protocol / TSP).

This module obtains and verifies RFC 3161 timestamp tokens. A timestamp token
is requested over the *signature* of a manifest, so it proves that the
signature (and therefore the signed claim) existed at or before the time
asserted by a trusted Time-Stamp Authority (TSA).

The token is an ``application/timestamp-token`` (a CMS ``SignedData`` whose
encapsulated content is an RFC 3161 ``TSTInfo``). It is stored alongside the
signature, *outside* the signed claim, because it can only be produced once the
signature exists.

Network access is only required when contacting a remote TSA via
:func:`request_timestamp`. Parsing, verification, and the local issuer
(:func:`issue_timestamp_token`) are fully offline.
"""

from __future__ import annotations

import secrets
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from asn1crypto import algos, cms, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

# A callable that, given a message (the signature bytes), returns a DER-encoded
# RFC 3161 timestamp token. ``sign_dataset`` / ``sign_file`` accept one of these
# so the transport (real HTTP TSA, local issuer, test double) is pluggable.
Timestamper = Callable[[bytes], bytes]

DEFAULT_HASH = "sha256"

_HASHES: dict[str, hashes.HashAlgorithm] = {
    "sha1": hashes.SHA1(),
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
    "sha512": hashes.SHA512(),
}

# PKIStatus values that indicate the TSA issued a token (RFC 3161 §2.4.2).
_GRANTED_STATUSES = {"granted", "granted_with_mods"}

# id-ct-TSTInfo content type for the encapsulated content.
_TST_INFO_CONTENT_TYPE = "tst_info"


class TimestampError(Exception):
    """Raised when a timestamp cannot be obtained, parsed, or verified."""


@dataclass(frozen=True)
class TimestampToken:
    """Parsed, human-readable view of an RFC 3161 timestamp token."""

    gen_time: datetime
    serial_number: int
    policy: str | None
    hash_algorithm: str
    message_imprint: bytes
    tsa_name: str | None
    token_der: bytes

    def to_dict(self) -> dict[str, object]:
        return {
            "gen_time": self.gen_time.isoformat(),
            "serial_number": str(self.serial_number),
            "policy": self.policy,
            "hash_algorithm": self.hash_algorithm,
            "tsa_name": self.tsa_name,
        }


@dataclass(frozen=True)
class TimestampVerification:
    """Outcome of verifying a timestamp token against a message."""

    verified: bool
    gen_time: datetime | None = None
    tsa_subject: str | None = None
    error: str | None = None


def _hash_algorithm(name: str) -> hashes.HashAlgorithm:
    try:
        return _HASHES[name]
    except KeyError as exc:
        raise TimestampError(f"Unsupported hash algorithm: {name}") from exc


def _digest(message: bytes, algorithm: str) -> bytes:
    hasher = hashes.Hash(_hash_algorithm(algorithm))
    hasher.update(message)
    return hasher.finalize()


def build_timestamp_request(
    message: bytes,
    *,
    hash_algorithm: str = DEFAULT_HASH,
    nonce: int | None = None,
    cert_req: bool = True,
) -> bytes:
    """Build a DER-encoded RFC 3161 ``TimeStampReq`` over ``message``.

    The request carries the hash of ``message`` (the message imprint), so the
    raw message is never transmitted to the TSA.
    """
    imprint = tsp.MessageImprint(
        {
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": hash_algorithm}),
            "hashed_message": _digest(message, hash_algorithm),
        }
    )
    request = tsp.TimeStampReq(
        {
            "version": 1,
            "message_imprint": imprint,
            "nonce": secrets.randbits(64) if nonce is None else nonce,
            "cert_req": cert_req,
        }
    )
    return bytes(request.dump())


def request_timestamp(
    message: bytes,
    tsa_url: str,
    *,
    hash_algorithm: str = DEFAULT_HASH,
    nonce: int | None = None,
    timeout: float = 10.0,
    headers: dict[str, str] | None = None,
) -> bytes:
    """Request a timestamp token over ``message`` from a remote RFC 3161 TSA.

    Returns the DER-encoded timestamp token (CMS ``ContentInfo``). Requires
    network access to ``tsa_url``.
    """
    if nonce is None:
        nonce = secrets.randbits(64)
    request_der = build_timestamp_request(
        message, hash_algorithm=hash_algorithm, nonce=nonce
    )

    req_headers = {"Content-Type": "application/timestamp-query"}
    if headers:
        req_headers.update(headers)
    http_request = urllib.request.Request(
        tsa_url, data=request_der, headers=req_headers, method="POST"
    )
    try:
        with urllib.request.urlopen(http_request, timeout=timeout) as response:
            body = response.read()
    except Exception as exc:  # noqa: BLE001 - surface any transport failure uniformly
        raise TimestampError(f"TSA request to {tsa_url} failed: {exc}") from exc

    try:
        ts_response = tsp.TimeStampResp.load(body)
    except ValueError as exc:
        raise TimestampError(f"Malformed TSA response from {tsa_url}: {exc}") from exc

    status = ts_response["status"]["status"].native
    if status not in _GRANTED_STATUSES:
        fail_info = ts_response["status"]["fail_info"].native
        raise TimestampError(f"TSA rejected the request (status={status}, fail_info={fail_info})")

    token = ts_response["time_stamp_token"]
    if token.native is None:
        raise TimestampError("TSA response did not include a timestamp token")
    token_der = token.dump()

    # Confirm the returned token actually covers our message and echoes the nonce
    # before we trust it enough to store it.
    tst_info = _load_tst_info(token_der)
    if tst_info["nonce"].native != nonce:
        raise TimestampError("TSA response nonce mismatch (possible replay)")
    expected = _digest(message, hash_algorithm)
    if tst_info["message_imprint"]["hashed_message"].native != expected:
        raise TimestampError("TSA response message imprint does not match the signed data")
    return bytes(token_der)


def make_http_timestamper(
    tsa_url: str,
    *,
    hash_algorithm: str = DEFAULT_HASH,
    timeout: float = 10.0,
) -> Timestamper:
    """Return a :data:`Timestamper` that fetches tokens from ``tsa_url``."""

    def _timestamper(message: bytes) -> bytes:
        return request_timestamp(
            message, tsa_url, hash_algorithm=hash_algorithm, timeout=timeout
        )

    return _timestamper


def _load_content_info(token_der: bytes) -> cms.ContentInfo:
    try:
        content_info = cms.ContentInfo.load(token_der)
    except ValueError as exc:
        raise TimestampError(f"Malformed timestamp token: {exc}") from exc
    if content_info["content_type"].native != "signed_data":
        raise TimestampError("Timestamp token is not a CMS SignedData structure")
    return content_info


def _encap_content(signed_data: cms.SignedData) -> tsp.TSTInfo:
    encap = signed_data["encap_content_info"]
    if encap["content_type"].native != _TST_INFO_CONTENT_TYPE:
        raise TimestampError("Timestamp token does not encapsulate a TSTInfo")
    try:
        return encap["content"].parsed
    except ValueError as exc:
        raise TimestampError(f"Malformed TSTInfo in timestamp token: {exc}") from exc


def _load_tst_info(token_der: bytes) -> tsp.TSTInfo:
    return _encap_content(_load_content_info(token_der)["content"])


def parse_timestamp_token(token_der: bytes) -> TimestampToken:
    """Parse a DER-encoded timestamp token into a :class:`TimestampToken`."""
    tst_info = _load_tst_info(token_der)
    imprint = tst_info["message_imprint"]
    tsa_general_name = tst_info["tsa"]
    return TimestampToken(
        gen_time=tst_info["gen_time"].native,
        serial_number=tst_info["serial_number"].native,
        policy=tst_info["policy"].native,
        hash_algorithm=imprint["hash_algorithm"]["algorithm"].native,
        message_imprint=imprint["hashed_message"].native,
        tsa_name=str(tsa_general_name.native) if tsa_general_name.native is not None else None,
        token_der=token_der,
    )


def _signer_certificate(
    signed_data: cms.SignedData,
    extra_certs: list[x509.Certificate] | None,
) -> x509.Certificate:
    """Locate the TSA signing certificate for the SignedData."""
    signer_info = signed_data["signer_infos"][0]
    sid = signer_info["sid"]

    candidates: list[x509.Certificate] = list(extra_certs or [])
    for choice in signed_data["certificates"]:
        if choice.name != "certificate":
            continue
        candidates.append(x509.load_der_x509_certificate(choice.chosen.dump()))

    if not candidates:
        raise TimestampError("Timestamp token contains no signing certificate")

    if sid.name == "issuer_and_serial_number":
        serial = sid.chosen["serial_number"].native
        for cert in candidates:
            if cert.serial_number == serial:
                return cert
    return candidates[0]


def _verify_cms_signature(signed_data: cms.SignedData, cert: x509.Certificate) -> None:
    """Verify the TSA's CMS signature over its signed attributes."""
    signer_info = signed_data["signer_infos"][0]
    digest_name = signer_info["digest_algorithm"]["algorithm"].native
    digest_alg = _hash_algorithm(digest_name)

    econtent = _encap_content(signed_data).dump()
    signed_attrs = signer_info["signed_attrs"]
    if not signed_attrs.native:
        raise TimestampError("Timestamp token is missing signed attributes")

    # The message-digest signed attribute must match the digest of the eContent.
    attr_digest = None
    for attr in signed_attrs:
        if attr["type"].native == "message_digest":
            attr_digest = attr["values"][0].native
    if attr_digest is None:
        raise TimestampError("Timestamp token is missing the message-digest attribute")
    if attr_digest != _digest(econtent, digest_name):
        raise TimestampError("Timestamp token message-digest attribute does not match TSTInfo")

    # CMS signs the DER of the signed attributes re-encoded with an explicit
    # SET OF tag (0x31) instead of the implicit [0] context tag (0xA0).
    signed_attrs_der = b"\x31" + signed_attrs.dump()[1:]
    signature = signer_info["signature"].native

    public_key = cert.public_key()
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, signed_attrs_der, padding.PKCS1v15(), digest_alg)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, signed_attrs_der, ec.ECDSA(digest_alg))
        else:
            raise TimestampError("Unsupported TSA public key type")
    except InvalidSignature as exc:
        raise TimestampError("Timestamp token signature is invalid") from exc


def verify_timestamp_token(
    token_der: bytes,
    message: bytes,
    *,
    tsa_certs: list[x509.Certificate] | None = None,
    check_validity: bool = True,
    now: datetime | None = None,
) -> TimestampVerification:
    """Verify a timestamp token against the ``message`` it should cover.

    Checks, in order:

    1. the token's message imprint equals the hash of ``message``;
    2. the TSA's CMS signature over the ``TSTInfo`` is valid;
    3. (optional) the TSA certificate is within its validity window;
    4. (optional) the TSA certificate is one of ``tsa_certs`` when pinned.

    Returns a :class:`TimestampVerification` rather than raising on a verification
    failure, so callers can fold the outcome into a larger result.
    """
    try:
        content_info = _load_content_info(token_der)
        signed_data = content_info["content"]
        tst_info = _load_tst_info(token_der)

        imprint = tst_info["message_imprint"]
        hash_name = imprint["hash_algorithm"]["algorithm"].native
        if imprint["hashed_message"].native != _digest(message, hash_name):
            return TimestampVerification(
                verified=False,
                error="Timestamp message imprint does not match the signed data",
            )

        cert = _signer_certificate(signed_data, tsa_certs)
        _verify_cms_signature(signed_data, cert)

        gen_time = tst_info["gen_time"].native
        tsa_subject = cert.subject.rfc4514_string()

        if check_validity:
            current = now or datetime.now(timezone.utc)
            not_before = _cert_not_before(cert)
            not_after = _cert_not_after(cert)
            if current < not_before or current > not_after:
                return TimestampVerification(
                    verified=False,
                    gen_time=gen_time,
                    tsa_subject=tsa_subject,
                    error="TSA certificate is outside its validity window",
                )

        if tsa_certs is not None:
            pinned = {c.fingerprint(hashes.SHA256()) for c in tsa_certs}
            if cert.fingerprint(hashes.SHA256()) not in pinned:
                return TimestampVerification(
                    verified=False,
                    gen_time=gen_time,
                    tsa_subject=tsa_subject,
                    error="TSA certificate is not in the trusted timestamp authority set",
                )

        return TimestampVerification(
            verified=True, gen_time=gen_time, tsa_subject=tsa_subject
        )
    except TimestampError as exc:
        return TimestampVerification(verified=False, error=str(exc))


@dataclass(frozen=True)
class TimestampEvaluation:
    """Verification view of a manifest's timestamp, for a verification result."""

    kind: str
    timestamp: str | None
    authority: str | None = None
    verified: bool | None = None
    # Set when the signed claim requires a trusted timestamp that is absent or
    # invalid. Callers should treat a non-None error as a verification failure.
    error: str | None = None


def evaluate_timestamp(
    *,
    timestamp_kind: str,
    asserted_timestamp: str | None,
    signature: bytes,
    token_der: bytes | None,
    tsa_certs: list[x509.Certificate] | None = None,
    now: datetime | None = None,
) -> TimestampEvaluation:
    """Resolve the trusted time for a verified signature.

    For ``rfc3161`` claims the token is required and must verify against the
    signature; a missing or invalid token is reported as an error so the caller
    can fail verification (this binds the externally-stored token to the signed
    claim and prevents silent token stripping). For ``self_asserted`` claims an
    attached token is verified opportunistically but never required.
    """
    from c2pa_health_imaging.manifest import TIMESTAMP_KIND_RFC3161

    if timestamp_kind == TIMESTAMP_KIND_RFC3161:
        if token_der is None:
            return TimestampEvaluation(
                kind=timestamp_kind,
                timestamp=asserted_timestamp,
                verified=False,
                error="Manifest claims an RFC 3161 timestamp but none is attached",
            )
        result = verify_timestamp_token(
            token_der, signature, tsa_certs=tsa_certs, now=now
        )
        if not result.verified:
            return TimestampEvaluation(
                kind=timestamp_kind,
                timestamp=asserted_timestamp,
                authority=result.tsa_subject,
                verified=False,
                error=result.error or "Timestamp token verification failed",
            )
        return TimestampEvaluation(
            kind=timestamp_kind,
            timestamp=result.gen_time.isoformat() if result.gen_time else asserted_timestamp,
            authority=result.tsa_subject,
            verified=True,
        )

    # self-asserted (or unknown) kind: verify an attached token if present, but
    # never require one.
    if token_der is not None:
        result = verify_timestamp_token(
            token_der, signature, tsa_certs=tsa_certs, now=now
        )
        return TimestampEvaluation(
            kind=timestamp_kind,
            timestamp=result.gen_time.isoformat()
            if (result.verified and result.gen_time)
            else asserted_timestamp,
            authority=result.tsa_subject,
            verified=result.verified,
        )
    return TimestampEvaluation(kind=timestamp_kind, timestamp=asserted_timestamp)


def _cert_not_before(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_before_utc"):
        return cert.not_valid_before_utc
    return cert.not_valid_before.replace(tzinfo=timezone.utc)


def _cert_not_after(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def issue_timestamp_token(
    request_der: bytes,
    *,
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
    cert: x509.Certificate,
    serial_number: int | None = None,
    gen_time: datetime | None = None,
    policy_oid: str = "1.3.6.1.4.1.0.1",
    accuracy_seconds: int | None = 1,
) -> bytes:
    """Issue an RFC 3161 timestamp token for ``request_der`` (a local TSA).

    Useful for air-gapped/enterprise deployments that run their own authority,
    and for tests. The signing ``cert`` should carry the id-kp-timeStamping
    extended key usage in production.
    """
    request = tsp.TimeStampReq.load(request_der)
    imprint = request["message_imprint"]
    gen_time = gen_time or datetime.now(timezone.utc)
    if serial_number is None:
        serial_number = secrets.randbits(64)

    tst_info_fields: dict[str, object] = {
        "version": 1,
        "policy": policy_oid,
        "message_imprint": imprint,
        "serial_number": serial_number,
        "gen_time": gen_time,
    }
    if accuracy_seconds is not None:
        tst_info_fields["accuracy"] = tsp.Accuracy({"seconds": accuracy_seconds})
    if request["nonce"].native is not None:
        tst_info_fields["nonce"] = request["nonce"].native
    tst_info = tsp.TSTInfo(tst_info_fields)
    tst_info_der = tst_info.dump()

    digest_name = "sha256"
    asn1_cert = asn1_x509.Certificate.load(
        cert.public_bytes(serialization.Encoding.DER)
    )
    signed_attrs = cms.CMSAttributes(
        [
            cms.CMSAttribute(
                {"type": "content_type", "values": [_TST_INFO_CONTENT_TYPE]}
            ),
            cms.CMSAttribute(
                {"type": "message_digest", "values": [_digest(tst_info_der, digest_name)]}
            ),
        ]
    )
    signed_attrs_der = b"\x31" + signed_attrs.dump()[1:]

    if isinstance(key, rsa.RSAPrivateKey):
        signature = key.sign(signed_attrs_der, padding.PKCS1v15(), _hash_algorithm(digest_name))
        signature_algo = "sha256_rsa"
    else:
        signature = key.sign(signed_attrs_der, ec.ECDSA(_hash_algorithm(digest_name)))
        signature_algo = "sha256_ecdsa"

    signer_info = cms.SignerInfo(
        {
            "version": 1,
            "sid": cms.SignerIdentifier(
                {
                    "issuer_and_serial_number": cms.IssuerAndSerialNumber(
                        {"issuer": asn1_cert.issuer, "serial_number": asn1_cert.serial_number}
                    )
                }
            ),
            "digest_algorithm": algos.DigestAlgorithm({"algorithm": digest_name}),
            "signed_attrs": signed_attrs,
            "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": signature_algo}),
            "signature": signature,
        }
    )

    signed_data = cms.SignedData(
        {
            "version": "v3",
            "digest_algorithms": [algos.DigestAlgorithm({"algorithm": digest_name})],
            "encap_content_info": cms.EncapsulatedContentInfo(
                {
                    "content_type": _TST_INFO_CONTENT_TYPE,
                    "content": tst_info,
                }
            ),
            "certificates": [asn1_cert],
            "signer_infos": [signer_info],
        }
    )
    content_info = cms.ContentInfo({"content_type": "signed_data", "content": signed_data})
    return bytes(content_info.dump())
