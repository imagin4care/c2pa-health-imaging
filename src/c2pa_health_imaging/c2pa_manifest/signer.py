from __future__ import annotations

from typing import Any

from c2pa import C2paSignerInfo, C2paSigningAlg, Settings, Signer
from cryptography import x509
from cryptography.hazmat.primitives import serialization


def _pem_bytes(
    private_key: Any,
    cert: x509.Certificate,
    cert_chain: list[x509.Certificate] | None,
) -> tuple[bytes, bytes]:
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    chain = cert_chain or [cert]
    cert_pem = b"".join(item.public_bytes(serialization.Encoding.PEM) for item in chain)
    return key_pem, cert_pem


def make_signer(
    private_key: Any,
    cert: x509.Certificate,
    *,
    cert_chain: list[x509.Certificate] | None = None,
    tsa_url: str | None = None,
) -> Signer:
    key_pem, cert_pem = _pem_bytes(private_key, cert, cert_chain)
    ta = tsa_url.encode("utf-8") if tsa_url else b""
    signer_info = C2paSignerInfo(C2paSigningAlg.ES256, cert_pem, key_pem, ta)
    if not tsa_url:
        # Timestamping is opt-in: signing must work fully offline when no TSA is given.
        # The wrapper rejects None in __init__, but the native lib accepts a null ta_url.
        signer_info.ta_url = None
    return Signer.from_info(signer_info)


def build_trust_settings(
    trust_anchors_pem: str | None,
    *,
    allow_untrusted: bool = False,
) -> Settings:
    payload: dict[str, Any] = {"verify": {"verify_trust": not allow_untrusted}}
    if trust_anchors_pem:
        payload["trust"] = {"trust_anchors": trust_anchors_pem}
    return Settings.from_dict(payload)
