from __future__ import annotations

from typing import cast

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID


def cert_subject(cert: x509.Certificate) -> str:
    for attribute in cert.subject:
        if attribute.oid == NameOID.COMMON_NAME:
            return cast(str, attribute.value)
    return cert.subject.rfc4514_string()


def cert_fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()
