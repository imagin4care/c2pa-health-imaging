from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_CERT_VALIDITY_DAYS = 365


@dataclass(frozen=True)
class KeyMaterial:
    private_key: object
    certificate: x509.Certificate
    certificate_chain: list[x509.Certificate]


def _build_name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _add_extensions(
    builder: x509.CertificateBuilder,
    extensions: list[x509.ExtensionType],
) -> x509.CertificateBuilder:
    for extension in extensions:
        critical = extension.oid in {
            x509.oid.ExtensionOID.BASIC_CONSTRAINTS,
            x509.oid.ExtensionOID.KEY_USAGE,
        }
        builder = builder.add_extension(extension, critical=critical)
    return builder


def _sign_certificate(
    *,
    subject: str,
    issuer_name: x509.Name,
    public_key,
    signing_key,
    serial_number: int,
    not_before: datetime,
    not_after: datetime,
    extensions: list[x509.ExtensionType],
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_build_name(subject))
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(serial_number)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    builder = _add_extensions(builder, extensions)
    return builder.sign(signing_key, hashes.SHA256())


def generate_keypair(
    subject: str = "Health Imaging Provenance Signer",
    *,
    validity_days: int = DEFAULT_CERT_VALIDITY_DAYS,
) -> tuple[object, x509.Certificate]:
    """Generate an ECDSA P-256 private key and C2PA-compatible signing certificate chain."""
    material = generate_key_material(subject, validity_days=validity_days)
    return material.private_key, material.certificate


def generate_key_material(
    subject: str = "Health Imaging Provenance Signer",
    *,
    validity_days: int = DEFAULT_CERT_VALIDITY_DAYS,
) -> KeyMaterial:
    """Generate signing key material with root, intermediate, and leaf certificates."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    intermediate_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(minutes=1)
    not_after = now + timedelta(days=validity_days)

    root_name = _build_name("Health Imaging Provenance Root CA")
    root_cert = _sign_certificate(
        subject="Health Imaging Provenance Root CA",
        issuer_name=root_name,
        public_key=root_key.public_key(),
        signing_key=root_key,
        serial_number=x509.random_serial_number(),
        not_before=not_before,
        not_after=not_after,
        extensions=[
            x509.BasicConstraints(ca=True, path_length=None),
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()),
        ],
    )

    intermediate_name = _build_name("Health Imaging Provenance Intermediate CA")
    intermediate_cert = _sign_certificate(
        subject="Health Imaging Provenance Intermediate CA",
        issuer_name=root_name,
        public_key=intermediate_key.public_key(),
        signing_key=root_key,
        serial_number=x509.random_serial_number(),
        not_before=not_before,
        not_after=not_after,
        extensions=[
            x509.BasicConstraints(ca=True, path_length=None),
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            x509.SubjectKeyIdentifier.from_public_key(intermediate_key.public_key()),
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
        ],
    )

    leaf_cert = _sign_certificate(
        subject=subject,
        issuer_name=intermediate_name,
        public_key=leaf_key.public_key(),
        signing_key=intermediate_key,
        serial_number=x509.random_serial_number(),
        not_before=not_before,
        not_after=not_after,
        extensions=[
            x509.BasicConstraints(ca=False, path_length=None),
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]),
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            x509.AuthorityKeyIdentifier.from_issuer_public_key(intermediate_key.public_key()),
        ],
    )

    return KeyMaterial(
        private_key=leaf_key,
        certificate=leaf_cert,
        certificate_chain=[leaf_cert, intermediate_cert, root_cert],
    )


def certificate_chain_pem(chain: list[x509.Certificate]) -> str:
    return "".join(cert.public_bytes(serialization.Encoding.PEM).decode("utf-8") for cert in chain)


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
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - best effort on non-POSIX filesystems
        pass


def save_certificate(cert, path: str | Path) -> None:
    Path(path).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def save_certificate_chain(chain: list[x509.Certificate], path: str | Path) -> None:
    Path(path).write_bytes(
        b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in chain)
    )


def load_private_key(path: str | Path, *, password: str | None = None):
    data = Path(path).read_bytes()
    pwd = password.encode("utf-8") if password else None
    return serialization.load_pem_private_key(data, password=pwd)


def load_certificate(path: str | Path):
    data = Path(path).read_bytes()
    return x509.load_pem_x509_certificate(data)


def load_certificate_chain(path: str | Path) -> list[x509.Certificate]:
    raw = Path(path).read_bytes()
    certificates: list[x509.Certificate] = []
    for block in raw.split(b"-----END CERTIFICATE-----"):
        block = block.strip()
        if not block:
            continue
        pem = block + b"\n-----END CERTIFICATE-----\n"
        if b"-----BEGIN CERTIFICATE-----" not in pem:
            pem = b"-----BEGIN CERTIFICATE-----\n" + pem
        certificates.append(x509.load_pem_x509_certificate(pem))
    if not certificates:
        raise ValueError(f"No certificates found in {path}")
    return certificates
