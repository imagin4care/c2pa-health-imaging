from __future__ import annotations

import base64
from pathlib import Path

from fastapi.testclient import TestClient

from c2pa_health_enterprise.api.app import ServiceConfig, create_app
from c2pa_health_enterprise.pki.ca import ManagedCertificateAuthority
from c2pa_health_enterprise.reporting.telemetry import TelemetryLog

API_KEY = "test-secret"


def _client(
    managed_ca: ManagedCertificateAuthority,
    trust_anchor_file: Path,
    telemetry: TelemetryLog | None = None,
) -> TestClient:
    credential = managed_ca.issue_device_credential("api-signer")
    config = ServiceConfig(
        api_key=API_KEY,
        private_key=credential.private_key,
        certificate=credential.certificate,
        certificate_chain=credential.certificate_chain,
        trust_anchor_paths=[trust_anchor_file],
    )
    return TestClient(create_app(config, telemetry))


def test_health_is_public(managed_ca, trust_anchor_file):
    client = _client(managed_ca, trust_anchor_file)
    assert client.get("/health").json() == {"status": "ok"}


def test_requests_require_api_key(managed_ca, trust_anchor_file, dicom_file):
    client = _client(managed_ca, trust_anchor_file)
    response = client.post(
        "/v1/sign", files={"file": ("scan.dcm", dicom_file.read_bytes())}
    )
    assert response.status_code == 401


def test_sign_then_verify_round_trip(managed_ca, trust_anchor_file, dicom_file):
    telemetry = TelemetryLog()
    client = _client(managed_ca, trust_anchor_file, telemetry)
    headers = {"X-API-Key": API_KEY}

    signed = client.post(
        "/v1/sign",
        files={"file": ("scan.dcm", dicom_file.read_bytes())},
        headers=headers,
    )
    assert signed.status_code == 200
    manifest_bytes = base64.b64decode(signed.json()["manifest_b64"])

    verified = client.post(
        "/v1/verify",
        files={
            "file": ("scan.dcm", dicom_file.read_bytes()),
            "manifest": ("scan.dcm.c2pa", manifest_bytes),
        },
        headers=headers,
    )
    assert verified.status_code == 200
    assert verified.json()["status"] == "valid"
    assert telemetry.events and telemetry.events[-1].status == "valid"


def test_batch_verify(managed_ca, trust_anchor_file, dicom_file):
    client = _client(managed_ca, trust_anchor_file)
    headers = {"X-API-Key": API_KEY}
    signed = client.post(
        "/v1/sign",
        files={"file": ("scan.dcm", dicom_file.read_bytes())},
        headers=headers,
    )
    manifest_bytes = base64.b64decode(signed.json()["manifest_b64"])

    response = client.post(
        "/v1/batch/verify",
        files=[
            ("files", ("scan.dcm", dicom_file.read_bytes())),
            ("manifests", ("scan.dcm.c2pa", manifest_bytes)),
        ],
        headers=headers,
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["count"] == 1
    assert payload["results"][0]["status"] == "valid"
