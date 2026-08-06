from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np

from c2pa_health_imaging.binding import VerificationResult
from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.formats import FileFormat
from c2pa_health_imaging.manifest import Manifest
from c2pa_health_imaging.nifti.loader import extract_binding_data
from c2pa_health_imaging.process_chain import ProcessChain
from c2pa_health_imaging.provenance import (
    BindingInputs,
    inspect_asset,
    sign_asset,
    verify_asset,
)


class _NiftiBinder:
    file_format = FileFormat.NIFTI

    def extract_for_sign(
        self, file_path: Path, binding_profile: BindingProfile | None
    ) -> BindingInputs:
        pixels, metadata = extract_binding_data(file_path)
        return BindingInputs(pixels, metadata)

    def extract_for_verify(
        self, file_path: Path, health_manifest: Manifest
    ) -> tuple[np.ndarray, dict[str, Any]]:
        return extract_binding_data(file_path)


_BINDER = _NiftiBinder()


def sign_file(
    file_path: str | Path,
    private_key,
    cert,
    process_chain: ProcessChain | None = None,
    binding_profile: BindingProfile | None = None,
    *,
    cert_chain: list | None = None,
    tsa_url: str | None = None,
    out_manifest: str | Path | None = None,
) -> Path:
    # binding_profile is accepted for signature parity with other formats; NIfTI binding
    # uses the full header/affine and does not select metadata keywords.
    return sign_asset(
        _BINDER,
        file_path,
        private_key,
        cert,
        process_chain,
        binding_profile,
        cert_chain=cert_chain,
        tsa_url=tsa_url,
        out_manifest=out_manifest,
    )


def verify_file(
    file_path: str | Path,
    manifest: str | Path | None = None,
    *,
    trust_settings=None,
) -> VerificationResult:
    return verify_asset(_BINDER, file_path, manifest, trust_settings=trust_settings)


def inspect_file(
    file_path: str | Path,
    manifest: str | Path | None = None,
) -> dict[str, Any] | None:
    return inspect_asset(file_path, manifest)
