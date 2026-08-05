from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from c2pa import Builder, Context

from c2pa_health_imaging.c2pa_manifest.definition import build_manifest_definition
from c2pa_health_imaging.c2pa_manifest.paths import (
    c2pa_ingredient_mime,
    manifest_path,
)
from c2pa_health_imaging.c2pa_manifest.signer import make_signer
from c2pa_health_imaging.formats import FileFormat
from c2pa_health_imaging.manifest import Manifest

# Minimal 1x1 PNG used as an internal signing carrier for formats the C2PA SDK does
# not natively support (DICOM, NIfTI). The real asset is bound via ingredient and the
# custom health-binding assertion; the carrier itself is discarded (set_no_embed).
_SIGNING_CARRIER_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de"
    "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
)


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
    asset_path = Path(asset_path)
    ingredient_mime = c2pa_ingredient_mime(file_format)
    ingredient_def = json.dumps(
        {
            "title": asset_path.name,
            "relationship": "parentOf",
            "format": ingredient_mime,
        }
    )
    target = Path(out_manifest) if out_manifest else manifest_path(asset_path)

    with Context() as ctx:
        with make_signer(private_key, cert, cert_chain=cert_chain, tsa_url=tsa_url) as signer:
            with Builder(build_manifest_definition(manifest), ctx) as builder:
                with asset_path.open("rb") as ingredient_stream:
                    builder.add_ingredient(ingredient_def, ingredient_mime, ingredient_stream)
                builder.set_no_embed()
                with io.BytesIO(_SIGNING_CARRIER_PNG) as carrier:
                    manifest_bytes = builder.sign(signer, "image/png", carrier, io.BytesIO())

    target.write_bytes(manifest_bytes)
    return target
