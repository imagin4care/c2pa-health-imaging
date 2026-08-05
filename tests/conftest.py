from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from c2pa_health_imaging.crypto.keys import KeyMaterial, load_certificate_chain

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture()
def c2pa_signer_material() -> KeyMaterial:
    cert_path = FIXTURES_DIR / "es256_certs.pem"
    key_path = FIXTURES_DIR / "es256_private.key"
    chain = load_certificate_chain(cert_path)
    private_key = load_pem_private_key(key_path.read_bytes(), password=None)
    return KeyMaterial(
        private_key=private_key,
        certificate=chain[0],
        certificate_chain=chain,
    )


@pytest.fixture()
def c2pa_trust_bundle(tmp_path: Path, c2pa_signer_material: KeyMaterial) -> Path:
    """Trust anchor PEM containing the C2PA test root CA."""
    root_cert = c2pa_signer_material.certificate_chain[-1]
    trust_path = tmp_path / "trust.pem"
    trust_path.write_bytes(root_cert.public_bytes(serialization.Encoding.PEM))
    return trust_path
