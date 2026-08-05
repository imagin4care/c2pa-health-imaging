from __future__ import annotations

import uuid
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
    describe_capacity,
    embed_volume,
    extract_volume,
    remove_volume,
)

SECRET = "test-project-secret"
PROJECT = "hospital-a"


def test_round_trip_recovers_authenticated_payload(phantom_volume: np.ndarray):
    payload = uuid.uuid4().bytes
    marked = embed_volume(
        phantom_volume, payload, project_secret=SECRET, project_id=PROJECT
    )
    result = extract_volume(marked, project_secret=SECRET, project_id=PROJECT)

    assert result.success
    assert result.payload_body == payload
    assert result.chunks_recovered == result.chunks_required


def test_watermark_is_visually_negligible(phantom_volume: np.ndarray):
    marked = embed_volume(
        phantom_volume, uuid.uuid4().bytes, project_secret=SECRET, project_id=PROJECT
    )
    delta = np.abs(marked.astype(np.int64) - phantom_volume.astype(np.int64))
    signal = float(phantom_volume.max() - phantom_volume.min())
    assert delta.mean() < 0.01 * signal


def test_wrong_secret_cannot_read_watermark(phantom_volume: np.ndarray):
    marked = embed_volume(
        phantom_volume, uuid.uuid4().bytes, project_secret=SECRET, project_id=PROJECT
    )
    assert not extract_volume(
        marked, project_secret="not-the-secret", project_id=PROJECT
    ).success
    assert not extract_volume(
        marked, project_secret=SECRET, project_id="other-hospital"
    ).success


def test_unwatermarked_volume_reports_nothing(phantom_volume: np.ndarray):
    result = extract_volume(phantom_volume, project_secret=SECRET, project_id=PROJECT)
    assert not result.success
    assert result.payload_body is None


def test_lsb_scrub_does_not_remove_watermark(phantom_volume: np.ndarray):
    """The attack that erased the old LSB mark leaves this one intact."""
    payload = uuid.uuid4().bytes
    marked = embed_volume(
        phantom_volume, payload, project_secret=SECRET, project_id=PROJECT
    )
    rng = np.random.default_rng(0)
    scrubbed = (marked & ~np.array(1, dtype=marked.dtype)) | rng.integers(
        0, 2, size=marked.shape
    ).astype(marked.dtype)

    result = extract_volume(scrubbed, project_secret=SECRET, project_id=PROJECT)
    assert result.success
    assert result.payload_body == payload


def test_survives_slice_cropping(phantom_volume: np.ndarray):
    payload = uuid.uuid4().bytes
    marked = embed_volume(
        phantom_volume, payload, project_secret=SECRET, project_id=PROJECT
    )
    _, plan = describe_capacity(phantom_volume)
    # Drop leading slices so chunk assignment is rotated, not aligned.
    cropped = marked[plan.chunk_count + 1 :]

    result = extract_volume(cropped, project_secret=SECRET, project_id=PROJECT)
    assert result.success
    assert result.payload_body == payload


def test_survives_in_plane_rotation(phantom_volume: np.ndarray):
    """Rotation moves the mark by whole Mellin cells instead of destroying it."""
    payload = uuid.uuid4().bytes
    marked = embed_volume(
        phantom_volume, payload, project_secret=SECRET, project_id=PROJECT
    )
    rotated = np.rot90(marked, k=1, axes=(1, 2)).copy()

    result = extract_volume(rotated, project_secret=SECRET, project_id=PROJECT)
    assert result.success
    assert result.payload_body == payload
    assert result.angular_shift != 0


def test_survives_moderate_gaussian_noise(phantom_volume: np.ndarray):
    payload = uuid.uuid4().bytes
    marked = embed_volume(
        phantom_volume, payload, project_secret=SECRET, project_id=PROJECT
    )
    rng = np.random.default_rng(3)
    noisy = np.clip(
        marked.astype(np.float64) + rng.normal(0, 10, marked.shape), 0, None
    ).astype(marked.dtype)

    result = extract_volume(noisy, project_secret=SECRET, project_id=PROJECT)
    assert result.success
    assert result.payload_body == payload


def test_key_holder_can_remove_the_watermark(phantom_volume: np.ndarray):
    payload = uuid.uuid4().bytes
    marked = embed_volume(
        phantom_volume, payload, project_secret=SECRET, project_id=PROJECT
    )
    embed_delta = np.abs(marked.astype(np.int64) - phantom_volume.astype(np.int64))

    result = remove_volume(marked, project_secret=SECRET, project_id=PROJECT)
    assert result.success
    assert result.payload_body == payload

    residual = np.abs(result.volume.astype(np.int64) - phantom_volume.astype(np.int64))
    # Removal restores the original far more closely than the mark disturbed it.
    assert residual.mean() < embed_delta.mean() / 10
    # And the mark is gone, not merely weakened.
    assert not extract_volume(
        result.volume, project_secret=SECRET, project_id=PROJECT
    ).success


def test_removal_refused_without_the_secret(phantom_volume: np.ndarray):
    marked = embed_volume(
        phantom_volume, uuid.uuid4().bytes, project_secret=SECRET, project_id=PROJECT
    )
    assert not remove_volume(
        marked, project_secret="not-the-secret", project_id=PROJECT
    ).success
    assert not remove_volume(
        phantom_volume, project_secret=SECRET, project_id=PROJECT
    ).success


def test_volume_too_small_raises_capacity_error():
    tiny = np.zeros((4, 32, 32), dtype=np.int16)
    with pytest.raises(WatermarkCapacityError):
        embed_volume(tiny, uuid.uuid4().bytes, project_secret=SECRET, project_id=PROJECT)


def test_durable_credentials_survive_sidecar_stripping(
    tmp_path: Path,
    managed_ca: ManagedCertificateAuthority,
    watermarkable_dicom: Path,
    trust_anchor_file: Path,
):
    service = DurableCredentialService(
        LocalProvenanceRepository(tmp_path / "repo"),
        project_secret=SECRET,
        project_id=PROJECT,
    )
    credential = managed_ca.issue_device_credential("pacs-gw-01")

    protected = service.protect_dicom(
        watermarkable_dicom,
        credential.private_key,
        credential.certificate,
        cert_chain=credential.certificate_chain,
    )
    trust = build_c2pa_trust_settings(trust_cert=[trust_anchor_file])

    assert (
        service.verify_with_recovery(protected.file_path, trust_settings=trust).status
        == VerificationStatus.VALID
    )

    # Simulate a non-compliant PACS stripping the sidecar.
    protected.manifest_path.unlink()
    recovered = service.verify_with_recovery(protected.file_path, trust_settings=trust)
    assert recovered.status == VerificationStatus.VALID
    assert service.extract_provenance_id(protected.file_path) == protected.provenance_id
