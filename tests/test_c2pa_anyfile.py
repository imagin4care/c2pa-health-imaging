"""Tests for the temporary any-file C2PA MIME allowlist shim."""

from __future__ import annotations

import io
from pathlib import Path

from c2pa import Builder, Context, C2paError

from c2pa_health_imaging.c2pa_anyfile import allow_any_mime, sign_no_embed
from c2pa_health_imaging.c2pa_manifest.signer import make_signer
from c2pa_health_imaging.crypto.keys import KeyMaterial


def test_allow_any_mime_lets_builder_accept_unknown_format(
    c2pa_signer_material: KeyMaterial,
    tmp_path: Path,
):
    asset = tmp_path / "blob.bin"
    asset.write_bytes(b"arbitrary-asset-bytes")
    manifest = {
        "claim_generator_info": [{"name": "c2pa-anyfile-test", "version": "0"}],
        "title": "anyfile probe",
        "assertions": [
            {"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created"}]}}
        ],
    }

    with Context() as ctx:
        with make_signer(
            c2pa_signer_material.private_key,
            c2pa_signer_material.certificate,
            cert_chain=c2pa_signer_material.certificate_chain,
        ) as signer:
            with Builder(manifest, ctx) as builder:
                builder.set_no_embed()
                with asset.open("rb") as source:
                    # Without the shim this raises NotSupported for unknown MIME.
                    try:
                        builder.sign(signer, "application/octet-stream", source, io.BytesIO())
                        raised = False
                    except C2paError.NotSupported:
                        raised = True
                    assert raised

            with Builder(manifest, ctx) as builder:
                builder.set_no_embed()
                with asset.open("rb") as source:
                    payload = sign_no_embed(
                        builder, signer, "application/octet-stream", source, io.BytesIO()
                    )
    assert isinstance(payload, (bytes, bytearray))
    assert len(payload) > 0


def test_allow_any_mime_restores_original_validator():
    import c2pa.c2pa as c2pa_mod

    original = c2pa_mod._validate_and_encode_format
    with allow_any_mime():
        assert c2pa_mod._validate_and_encode_format is not original
    assert c2pa_mod._validate_and_encode_format is original
