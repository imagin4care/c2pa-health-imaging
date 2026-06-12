from __future__ import annotations

from typing import cast

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID


def sign_claim(claim_bytes: bytes, private_key) -> bytes:
    """Sign claim bytes with ECDSA P-256 / SHA-256."""
    signature = private_key.sign(claim_bytes, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature)
    return utils.encode_dss_signature(r, s)


def verify_signature(claim_bytes: bytes, signature: bytes, cert: x509.Certificate) -> bool:
    """Verify an ECDSA signature against the certificate public key."""
    public_key = cert.public_key()
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        return False
    try:
        public_key.verify(signature, claim_bytes, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def cert_subject(cert: x509.Certificate) -> str:
    for attribute in cert.subject:
        if attribute.oid == NameOID.COMMON_NAME:
            return cast(str, attribute.value)
    return cert.subject.rfc4514_string()


def cert_fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()
