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


@pytest.fixture()
def trust_anchor_file(tmp_path: Path, managed_ca: ManagedCertificateAuthority) -> Path:
    path = tmp_path / "org-root.pem"
    path.write_text(managed_ca.trust_anchor_pem(), encoding="utf-8")
    return path
