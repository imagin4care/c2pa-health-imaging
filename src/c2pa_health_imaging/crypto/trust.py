from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509

from c2pa_health_imaging.crypto.signing import cert_fingerprint


@dataclass(frozen=True)
class TrustPolicy:
    """Trust anchors and certificate validity rules for verification."""

    trusted_fingerprints: frozenset[str] = frozenset()
    require_trusted_signer: bool = False
    check_validity: bool = True

    @classmethod
    def from_certificates(
        cls,
        certificates: list[x509.Certificate],
        *,
        require_trusted_signer: bool = True,
        check_validity: bool = True,
    ) -> TrustPolicy:
        return cls(
            trusted_fingerprints=frozenset(cert_fingerprint(cert) for cert in certificates),
            require_trusted_signer=require_trusted_signer,
            check_validity=check_validity,
        )

    @classmethod
    def from_fingerprints(
        cls,
        fingerprints: set[str] | frozenset[str],
        *,
        require_trusted_signer: bool = True,
        check_validity: bool = True,
    ) -> TrustPolicy:
        normalized = frozenset(fp.lower().replace(":", "") for fp in fingerprints)
        return cls(
            trusted_fingerprints=normalized,
            require_trusted_signer=require_trusted_signer,
            check_validity=check_validity,
        )

    @classmethod
    def load_bundle(cls, path: str | Path, **kwargs) -> TrustPolicy:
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
        return cls.from_certificates(certificates, **kwargs)


@dataclass(frozen=True)
class TrustValidationResult:
    trusted: bool
    error: str | None = None


def validate_signer_certificate(
    cert: x509.Certificate,
    policy: TrustPolicy | None,
    *,
    now: datetime | None = None,
) -> TrustValidationResult:
    """Validate signer certificate against trust policy and validity window."""
    if policy is None:
        policy = TrustPolicy()

    if policy.check_validity:
        current = now or datetime.now(timezone.utc)
        not_before = (
            cert.not_valid_before_utc
            if hasattr(cert, "not_valid_before_utc")
            else cert.not_valid_before.replace(tzinfo=timezone.utc)
        )
        not_after = (
            cert.not_valid_after_utc
            if hasattr(cert, "not_valid_after_utc")
            else cert.not_valid_after.replace(tzinfo=timezone.utc)
        )
        if current < not_before:
            return TrustValidationResult(trusted=False, error="Signer certificate is not yet valid")
        if current > not_after:
            return TrustValidationResult(trusted=False, error="Signer certificate has expired")

    if policy.require_trusted_signer:
        fingerprint = cert_fingerprint(cert).lower()
        if not policy.trusted_fingerprints:
            return TrustValidationResult(
                trusted=False,
                error="No trusted signers configured",
            )
        if fingerprint not in policy.trusted_fingerprints:
            return TrustValidationResult(
                trusted=False,
                error="Signer certificate is not in the trusted key set",
            )

    return TrustValidationResult(trusted=True)
