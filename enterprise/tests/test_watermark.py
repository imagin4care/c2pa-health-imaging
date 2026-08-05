from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
from c2pa_health_imaging.binding import VerificationStatus
from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings

from c2pa_health_enterprise.pki.ca import ManagedCertificateAuthority
from c2pa_health_enterprise.watermark import (
    DurableCredentialService,
    LocalProvenanceRepository,
    WatermarkCapacityError,
    embed_payload,
    extract_payload,
    extract_payload_any_orientation,
)


def test_lsb_round_trip():
    pixels = np.arange(4096, dtype=np.uint16).reshape(64, 64)
    payload = b"provenance-id-0123456789abcdef"
    marked = embed_payload(pixels, payload)
    assert marked.shape == pixels.shape
    assert np.max(np.abs(marked.astype(np.int32) - pixels.astype(np.int32))) <= 1
    assert extract_payload(marked) == payload


def test_lsb_no_watermark_returns_none():
    pixels = np.zeros((32, 32), dtype=np.uint16)
    assert extract_payload(pixels) is None


def test_orientation_search_recovers_reoriented_volume():
    rng = np.random.default_rng(seed=11)
    volume = rng.integers(0, 4096, size=(20, 30, 40), dtype=np.int16)
    payload = b"\x01\x02\x03\x04" * 4
    marked = embed_payload(volume, payload)

    reoriented = np.transpose(marked, (2, 0, 1))[::-1, :, ::-1]
    assert extract_payload(reoriented) is None  # naive order is scrambled
    assert extract_payload_any_orientation(reoriented) == payload
    assert extract_payload_any_orientation(marked) == payload  # identity still works


def test_lsb_capacity_error():
    pixels = np.zeros((2, 2), dtype=np.uint16)
    with pytest.raises(WatermarkCapacityError):
        embed_payload(pixels, b"x" * 64)


def test_durable_credentials_survive_sidecar_stripping(
    tmp_path: Path,
    managed_ca: ManagedCertificateAuthority,
    dicom_file: Path,
    trust_anchor_file: Path,
):
    repository = LocalProvenanceRepository(tmp_path / "repo")
    service = DurableCredentialService(repository)
    credential = managed_ca.issue_device_credential("pacs-gw-01")

    protected = service.protect_dicom(
        dicom_file,
        credential.private_key,
        credential.certificate,
        cert_chain=credential.certificate_chain,
    )
    trust = build_c2pa_trust_settings(trust_cert=[trust_anchor_file])

    # Baseline: watermarked + signed file verifies.
    result = service.verify_with_recovery(protected.file_path, trust_settings=trust)
    assert result.status == VerificationStatus.VALID

    # Simulate a non-compliant PACS stripping the sidecar.
    protected.manifest_path.unlink()
    recovered = service.verify_with_recovery(protected.file_path, trust_settings=trust)
    assert recovered.status == VerificationStatus.VALID

    # The watermark alone identifies the provenance record.
    assert service.extract_provenance_id(protected.file_path) == protected.provenance_id
