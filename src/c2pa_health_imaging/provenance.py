from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol

import numpy as np

from c2pa_health_imaging.binding import (
    CannotDecode,
    VerificationResult,
    VerificationStatus,
    binding_hash,
)
from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.c2pa_manifest import (
    c2pa_asset_mime,
    inspect_manifest_store,
    manifest_path,
    read_manifest_store,
    sign_detached,
)
from c2pa_health_imaging.crypto.signing import cert_subject
from c2pa_health_imaging.formats import FileFormat
from c2pa_health_imaging.manifest import Manifest, build_manifest
from c2pa_health_imaging.process_chain import ProcessChain


class BindingInputs:
    """Decoded pixel/metadata payload that feeds the binding hash."""

    def __init__(
        self,
        pixels: np.ndarray,
        metadata: dict[str, Any],
        binding_keywords: list[str] | None = None,
    ) -> None:
        self.pixels = pixels
        self.metadata = metadata
        self.binding_keywords = binding_keywords


class FormatBinder(Protocol):
    """Strategy describing how a concrete imaging format is bound and re-decoded.

    Implementations isolate the format-specific extraction logic; the sign/verify/
    inspect workflows below are shared across every supported format.
    """

    file_format: FileFormat

    def extract_for_sign(
        self, file_path: Path, binding_profile: BindingProfile | None
    ) -> BindingInputs: ...

    def extract_for_verify(
        self, file_path: Path, health_manifest: Manifest
    ) -> tuple[np.ndarray, dict[str, Any]]: ...


def sign_asset(
    binder: FormatBinder,
    file_path: str | Path,
    private_key: Any,
    cert: Any,
    process_chain: ProcessChain | None = None,
    binding_profile: BindingProfile | None = None,
    *,
    cert_chain: list | None = None,
    tsa_url: str | None = None,
    out_manifest: str | Path | None = None,
) -> Path:
    file_path = Path(file_path)
    inputs = binder.extract_for_sign(file_path, binding_profile)
    manifest = build_manifest(
        file_format=binder.file_format.value,
        binding_hash=binding_hash(inputs.pixels, inputs.metadata),
        process_chain=process_chain or ProcessChain(),
        signer_subject=cert_subject(cert),
        binding_keywords=inputs.binding_keywords,
    )
    return sign_detached(
        file_path,
        file_format=binder.file_format,
        manifest=manifest,
        private_key=private_key,
        cert=cert,
        cert_chain=cert_chain,
        tsa_url=tsa_url,
        out_manifest=out_manifest,
    )


def verify_asset(
    binder: FormatBinder,
    file_path: str | Path,
    manifest: str | Path | None = None,
    *,
    trust_settings: Any = None,
) -> VerificationResult:
    file_path = Path(file_path)
    fmt = binder.file_format.value
    manifest_file = Path(manifest) if manifest else manifest_path(file_path)

    if not manifest_file.exists():
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format=fmt,
            error=f"Detached manifest not found: {manifest_file}",
        )

    try:
        validation = read_manifest_store(
            manifest_file,
            trust_settings=trust_settings,
            asset_path=file_path,
            asset_mime=c2pa_asset_mime(binder.file_format),
        )
    except Exception as exc:
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format=fmt,
            error=f"Failed to read C2PA manifest: {exc}",
        )

    health = validation.health_manifest
    if health is None:
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format=fmt,
            error="Health binding assertion not found in C2PA manifest",
        )

    if not validation.claim_signature_valid:
        return _result(
            VerificationStatus.UNTRUSTED,
            fmt,
            health,
            error="C2PA claim signature is not valid/trusted",
        )

    if validation.asset_hard_binding_valid is False:
        return _result(
            VerificationStatus.INVALID,
            fmt,
            health,
            error="C2PA asset hard binding mismatch",
        )

    try:
        pixels, metadata = binder.extract_for_verify(file_path, health)
        actual_hash = binding_hash(pixels, metadata)
    except CannotDecode as exc:
        return _result(VerificationStatus.CANNOT_VERIFY, fmt, health, error=str(exc))

    if actual_hash == health.binding_hash:
        return _result(VerificationStatus.VALID, fmt, health, actual_hash=actual_hash)
    return _result(
        VerificationStatus.INVALID,
        fmt,
        health,
        actual_hash=actual_hash,
        error="Binding hash mismatch",
    )


def inspect_asset(
    file_path: str | Path,
    manifest: str | Path | None = None,
) -> dict[str, Any] | None:
    manifest_file = Path(manifest) if manifest else manifest_path(file_path)
    if not manifest_file.exists():
        return None
    return inspect_manifest_store(manifest_file)


def _result(
    status: VerificationStatus,
    fmt: str,
    health: Manifest,
    *,
    actual_hash: str | None = None,
    error: str | None = None,
) -> VerificationResult:
    return VerificationResult(
        status=status,
        format=fmt,
        binding_hash=actual_hash,
        expected_binding_hash=health.binding_hash,
        signer_subject=health.signer_subject,
        process_chain=health.process_chain.to_list(),
        error=error,
    )
