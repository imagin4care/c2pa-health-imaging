from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_CERT_VALIDITY_DAYS = 365


def generate_keypair(
    subject: str = "Health Imaging Provenance Signer",
    *,
    validity_days: int = DEFAULT_CERT_VALIDITY_DAYS,
):
    """Generate an ECDSA P-256 private key and self-signed X.509 certificate."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    return private_key, cert


def save_private_key(
    private_key,
    path: str | Path,
    *,
    password: str | None = None,
) -> None:
    path = Path(path)
    encryption: serialization.KeySerializationEncryption
    if password:
        encryption = serialization.BestAvailableEncryption(password.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()
    path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
    )


def save_certificate(cert, path: str | Path) -> None:
    Path(path).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def load_private_key(path: str | Path, *, password: str | None = None):
    data = Path(path).read_bytes()
    pwd = password.encode("utf-8") if password else None
    return serialization.load_pem_private_key(data, password=pwd)


def load_certificate(path: str | Path):
    data = Path(path).read_bytes()
    return x509.load_pem_x509_certificate(data)
