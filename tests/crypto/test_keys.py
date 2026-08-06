from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from c2pa_health_imaging.crypto.keys import (
    generate_keypair,
    load_certificate,
    load_private_key,
    save_certificate,
    save_private_key,
)


def test_generate_keypair_and_save_load(tmp_path: Path):
    private_key, cert = generate_keypair("Test Signer")
    key_path = tmp_path / "key.pem"
    cert_path = tmp_path / "cert.pem"

    save_private_key(private_key, key_path)
    save_certificate(cert, cert_path)

    loaded_key = load_private_key(key_path)
    loaded_cert = load_certificate(cert_path)

    assert loaded_key is not None
    assert loaded_cert is not None
    assert loaded_cert.subject.rfc4514_string() == cert.subject.rfc4514_string()


def test_encrypted_private_key(tmp_path: Path):
    private_key, _cert = generate_keypair("Encrypted Signer")
    key_path = tmp_path / "encrypted.key"
    save_private_key(private_key, key_path, password="test-password")
    loaded = load_private_key(key_path, password="test-password")
    assert loaded is not None


def test_certificate_has_document_signing_eku():
    _private_key, cert = generate_keypair("EKU Signer")
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.EMAIL_PROTECTION in eku
