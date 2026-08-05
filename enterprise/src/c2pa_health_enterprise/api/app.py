"""FastAPI service wrapping the open-core sign/verify workflows at scale.

Deployments run this app behind a load balancer with one worker pool per node;
each request is stateless, so horizontal scaling is linear. Signing keys stay in
the service (managed custody) — clients upload assets, never key material.
"""

from __future__ import annotations

import base64
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings
from c2pa_health_imaging.dicom import signature as dicom_signature
from c2pa_health_imaging.formats import FileFormat, detect_format
from c2pa_health_imaging.nifti import signature as nifti_signature
from fastapi import Depends, FastAPI, File, HTTPException, Security, UploadFile
from fastapi.security import APIKeyHeader

from c2pa_health_enterprise.reporting.telemetry import TelemetryLog, event_from_verification

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


@dataclass
class ServiceConfig:
    """Server-side configuration: managed signing material and trust anchors."""

    api_key: str
    private_key: Any = None
    certificate: Any = None
    certificate_chain: list | None = None
    trust_anchor_paths: list[Path] | None = None
    tsa_url: str | None = None


def _ops_for(path: Path):
    fmt = detect_format(path)
    if fmt == FileFormat.DICOM:
        return dicom_signature
    if fmt == FileFormat.NIFTI:
        return nifti_signature
    raise HTTPException(status_code=422, detail=f"Unsupported file format: {path.name}")


def _result_payload(result) -> dict:
    return {
        "status": result.status.value,
        "format": result.format,
        "binding_hash": result.binding_hash,
        "expected_binding_hash": result.expected_binding_hash,
        "signer_subject": result.signer_subject,
        "process_chain": result.process_chain,
        "error": result.error,
    }


def create_app(config: ServiceConfig, telemetry: TelemetryLog | None = None) -> FastAPI:
    app = FastAPI(
        title="c2pa-health-imaging Enterprise API",
        version="0.0.1",
        docs_url=None,
        redoc_url=None,
    )
    log = telemetry if telemetry is not None else TelemetryLog()
    trust_settings = build_c2pa_trust_settings(trust_cert=config.trust_anchor_paths)

    def require_api_key(api_key: str | None = Security(_API_KEY_HEADER)) -> None:
        if not api_key or api_key != config.api_key:
            raise HTTPException(status_code=401, detail="Invalid or missing API key")

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/v1/verify", dependencies=[Depends(require_api_key)])
    async def verify(
        file: UploadFile = File(...),
        manifest: UploadFile = File(...),
    ) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            asset_path = Path(tmp) / (file.filename or "asset")
            asset_path.write_bytes(await file.read())
            manifest_path = Path(tmp) / "manifest.c2pa"
            manifest_path.write_bytes(await manifest.read())
            ops = _ops_for(asset_path)
            result = ops.verify_file(
                asset_path, manifest=manifest_path, trust_settings=trust_settings
            )
        log.append(event_from_verification(result))
        return _result_payload(result)

    @app.post("/v1/batch/verify", dependencies=[Depends(require_api_key)])
    async def batch_verify(
        files: list[UploadFile] = File(...),
        manifests: list[UploadFile] = File(...),
    ) -> dict:
        if len(files) != len(manifests):
            raise HTTPException(
                status_code=422, detail="files and manifests must have the same length"
            )
        results = []
        for upload, manifest in zip(files, manifests, strict=True):
            with tempfile.TemporaryDirectory() as tmp:
                asset_path = Path(tmp) / (upload.filename or "asset")
                asset_path.write_bytes(await upload.read())
                manifest_path = Path(tmp) / "manifest.c2pa"
                manifest_path.write_bytes(await manifest.read())
                ops = _ops_for(asset_path)
                result = ops.verify_file(
                    asset_path, manifest=manifest_path, trust_settings=trust_settings
                )
            log.append(event_from_verification(result))
            results.append({"file": upload.filename, **_result_payload(result)})
        return {"count": len(results), "results": results}

    @app.post("/v1/sign", dependencies=[Depends(require_api_key)])
    async def sign(file: UploadFile = File(...)) -> dict:
        if config.private_key is None or config.certificate is None:
            raise HTTPException(status_code=503, detail="Signing is not configured")
        with tempfile.TemporaryDirectory() as tmp:
            asset_path = Path(tmp) / (file.filename or "asset")
            asset_path.write_bytes(await file.read())
            ops = _ops_for(asset_path)
            manifest_path = ops.sign_file(
                asset_path,
                config.private_key,
                config.certificate,
                cert_chain=config.certificate_chain,
                tsa_url=config.tsa_url,
            )
            manifest_bytes = manifest_path.read_bytes()
        return {
            "file": file.filename,
            "manifest_b64": base64.b64encode(manifest_bytes).decode("ascii"),
        }

    return app
