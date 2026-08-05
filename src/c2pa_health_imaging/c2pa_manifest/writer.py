from __future__ import annotations

import io
from pathlib import Path
from typing import Any

from c2pa import Builder, Context

from c2pa_health_imaging.c2pa_anyfile import sign_no_embed
from c2pa_health_imaging.c2pa_manifest.definition import build_manifest_definition
from c2pa_health_imaging.c2pa_manifest.paths import (
    c2pa_asset_mime,
    manifest_path,
)
from c2pa_health_imaging.c2pa_manifest.signer import make_signer
from c2pa_health_imaging.formats import FileFormat
from c2pa_health_imaging.manifest import Manifest


def sign_detached(
    asset_path: str | Path,
    *,
    file_format: FileFormat,
    manifest: Manifest,
    private_key: Any,
    cert: Any,
    cert_chain: list | None = None,
    tsa_url: str | None = None,
    out_manifest: str | Path | None = None,
) -> Path:
    """Write a detached ``.c2pa`` sidecar hard-bound to the asset bytes.

    Uses the temporary ``c2pa_anyfile`` shim so DICOM/NIfTI can be signed as the
    primary asset (no PNG carrier). Requires ``set_no_embed()``.
    """
    asset_path = Path(asset_path)
    asset_mime = c2pa_asset_mime(file_format)
    target = Path(out_manifest) if out_manifest else manifest_path(asset_path)

    with Context() as ctx:
        with make_signer(private_key, cert, cert_chain=cert_chain, tsa_url=tsa_url) as signer:
            with Builder(build_manifest_definition(manifest), ctx) as builder:
                builder.set_no_embed()
                with asset_path.open("rb") as source:
                    manifest_bytes = sign_no_embed(
                        builder, signer, asset_mime, source, io.BytesIO()
                    )

    target.write_bytes(manifest_bytes)
    return target
