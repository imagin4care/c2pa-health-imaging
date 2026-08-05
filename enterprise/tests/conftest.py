from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
for entry in (ROOT / "src", ROOT, ROOT / "enterprise" / "src"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from tests.dicom.helpers import make_test_dataset, save_test_dataset  # noqa: E402

from c2pa_health_enterprise.pki.ca import ManagedCertificateAuthority  # noqa: E402


@pytest.fixture(scope="session")
def managed_ca() -> ManagedCertificateAuthority:
    return ManagedCertificateAuthority(organization="Imagin4Care Test")


@pytest.fixture()
def dicom_file(tmp_path: Path) -> Path:
    rng = np.random.default_rng(seed=7)
    pixels = rng.integers(0, 4096, size=(64, 64), dtype=np.uint16)
    path = tmp_path / "scan.dcm"
    save_test_dataset(make_test_dataset(pixels), str(path))
    return path


@pytest.fixture(scope="session")
def phantom_volume() -> np.ndarray:
    """Clinical-scale synthetic volume: 40 slices at 256x256, int16."""
    rng = np.random.default_rng(seed=11)
    h = w = 256
    yy, xx = np.mgrid[:h, :w]
    body = 900.0 * np.exp(-((yy - h / 2) ** 2 + (xx - w / 2) ** 2) / (2 * (h / 3.5) ** 2))
    slices = [
        np.clip(body * (0.8 + 0.4 * z / 39) + rng.normal(0, 25, (h, w)) + 150, 0, None)
        for z in range(40)
    ]
    return np.stack(slices).astype(np.int16)


@pytest.fixture()
def watermarkable_dicom(tmp_path: Path, phantom_volume: np.ndarray) -> Path:
    """Multi-frame DICOM large enough to carry a Fourier-Mellin watermark."""
    ds = make_test_dataset(phantom_volume[0])
    ds.NumberOfFrames = phantom_volume.shape[0]
    ds.Rows = phantom_volume.shape[1]
    ds.Columns = phantom_volume.shape[2]
    ds.PixelData = phantom_volume.astype("<i2").tobytes()
    ds.PixelRepresentation = 1
    path = tmp_path / "volume.dcm"
    save_test_dataset(ds, str(path))
    return path


@pytest.fixture()
def trust_anchor_file(tmp_path: Path, managed_ca: ManagedCertificateAuthority) -> Path:
    path = tmp_path / "org-root.pem"
    path.write_text(managed_ca.trust_anchor_pem(), encoding="utf-8")
    return path
