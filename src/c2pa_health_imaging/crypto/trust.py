from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from c2pa_health_imaging.c2pa_manifest import build_trust_settings
from c2pa_health_imaging.crypto.keys import load_certificate_chain


def _cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def build_c2pa_trust_settings(
    *,
    trust_cert: list[Path] | None = None,
    trust_bundle: Path | None = None,
    allow_untrusted: bool = False,
):
    if allow_untrusted:
        return build_trust_settings(None, allow_untrusted=True)

    anchors: list[str] = []
    for path in trust_cert or []:
        for cert in load_certificate_chain(path):
            anchors.append(_cert_pem(cert))

    if trust_bundle is not None:
        for cert in load_certificate_chain(trust_bundle):
            anchors.append(_cert_pem(cert))

    if not anchors:
        return build_trust_settings(None, allow_untrusted=False)

    return build_trust_settings("".join(anchors), allow_untrusted=False)
