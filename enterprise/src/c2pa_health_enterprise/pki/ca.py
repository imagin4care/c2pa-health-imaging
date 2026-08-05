"""Managed certificate authority for medical-device signing credentials.

This is the on-premise / reference implementation of the managed PKI. The hosted
service exposes the same operations over REST (see ``client.PKIServiceClient``);
both produce credentials that verify against a single organizational trust anchor.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum

from c2pa_health_imaging.crypto.keys import certificate_chain_pem
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_DEVICE_VALIDITY_DAYS = 90
DEFAULT_CA_VALIDITY_DAYS = 3650


class RevocationReason(str, Enum):
    UNSPECIFIED = "unspecified"
    KEY_COMPROMISE = "key_compromise"
    SUPERSEDED = "superseded"
    DEVICE_DECOMMISSIONED = "cessation_of_operation"


@dataclass(frozen=True)
class DeviceCredential:
    """Signing credential issued to a single edge device."""

    device_id: str
    private_key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate
    certificate_chain: list[x509.Certificate]

    @property
    def serial_number(self) -> int:
        return self.certificate.serial_number

    def chain_pem(self) -> str:
        return certificate_chain_pem(self.certificate_chain)


@dataclass
class _RevocationRecord:
    serial_number: int
    revoked_at: datetime
    reason: RevocationReason


def _name(common_name: str, organization: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


@dataclass
class ManagedCertificateAuthority:
    """Issues, rotates, and revokes C2PA-compatible device signing credentials.

    Every credential chains to one organizational root, so verifiers only need
    ``trust_anchor_pem()`` regardless of how many devices sign.
    """

    organization: str
    device_validity_days: int = DEFAULT_DEVICE_VALIDITY_DAYS
    _revocations: dict[int, _RevocationRecord] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        now = datetime.now(timezone.utc)
        not_before = now - timedelta(minutes=1)
        not_after = now + timedelta(days=DEFAULT_CA_VALIDITY_DAYS)

        self._root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = _name(f"{self.organization} Provenance Root CA", self.organization)
        self._root_cert = (
            x509.CertificateBuilder()
            .subject_name(root_name)
            .issuer_name(root_name)
            .public_key(self._root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(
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
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self._root_key.public_key()),
                critical=False,
            )
            .sign(self._root_key, hashes.SHA256())
        )

        self._issuing_key = ec.generate_private_key(ec.SECP256R1())
        issuing_name = _name(f"{self.organization} Device Issuing CA", self.organization)
        self._issuing_cert = (
            x509.CertificateBuilder()
            .subject_name(issuing_name)
            .issuer_name(root_name)
            .public_key(self._issuing_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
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
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self._issuing_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._root_key.public_key()),
                critical=False,
            )
            .sign(self._root_key, hashes.SHA256())
        )

    def trust_anchor_pem(self) -> str:
        """Root certificate PEM: the single anchor verifiers must trust."""
        return self._root_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    def issue_device_credential(self, device_id: str) -> DeviceCredential:
        now = datetime.now(timezone.utc)
        device_key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(_name(device_id, self.organization))
            .issuer_name(self._issuing_cert.subject)
            .public_key(device_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=self.device_validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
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
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(device_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self._issuing_key.public_key()
                ),
                critical=False,
            )
            .sign(self._issuing_key, hashes.SHA256())
        )
        return DeviceCredential(
            device_id=device_id,
            private_key=device_key,
            certificate=cert,
            certificate_chain=[cert, self._issuing_cert, self._root_cert],
        )

    def rotate_device_credential(self, credential: DeviceCredential) -> DeviceCredential:
        """Issue a replacement credential and revoke the previous one."""
        replacement = self.issue_device_credential(credential.device_id)
        self.revoke(credential.serial_number, RevocationReason.SUPERSEDED)
        return replacement

    def revoke(
        self,
        serial_number: int,
        reason: RevocationReason = RevocationReason.UNSPECIFIED,
    ) -> None:
        with self._lock:
            self._revocations[serial_number] = _RevocationRecord(
                serial_number=serial_number,
                revoked_at=datetime.now(timezone.utc),
                reason=reason,
            )

    def is_revoked(self, serial_number: int) -> bool:
        with self._lock:
            return serial_number in self._revocations

    def crl_pem(self) -> bytes:
        """Build a signed CRL covering every revoked device credential."""
        now = datetime.now(timezone.utc)
        with self._lock:
            records = list(self._revocations.values())
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self._issuing_cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=7))
        )
        for record in records:
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(record.serial_number)
                .revocation_date(record.revoked_at)
                .build()
            )
        crl = builder.sign(self._issuing_key, hashes.SHA256())
        return crl.public_bytes(serialization.Encoding.PEM)
