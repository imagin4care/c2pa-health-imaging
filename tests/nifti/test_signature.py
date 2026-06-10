import gzip
import shutil
from pathlib import Path

import nibabel as nib
import numpy as np

from c2pa_health_imaging.binding import VerificationStatus, binding_hash
from c2pa_health_imaging.crypto.keys import generate_keypair
from c2pa_health_imaging.nifti.loader import extract_binding_data
from c2pa_health_imaging.nifti.signature import sign_file, verify_file
from tests.nifti.helpers import make_test_nifti


def test_nii_and_nii_gz_share_binding_hash(tmp_path: Path):
    nii_path = make_test_nifti(tmp_path / "volume.nii")
    gz_path = tmp_path / "volume.nii.gz"
    with open(nii_path, "rb") as src, gzip.open(gz_path, "wb") as dst:
        shutil.copyfileobj(src, dst)

    pixels_a, meta_a = extract_binding_data(nii_path)
    pixels_b, meta_b = extract_binding_data(gz_path)

    assert binding_hash(pixels_a, meta_a) == binding_hash(pixels_b, meta_b)


def test_sign_and_verify_nifti(tmp_path: Path):
    nii_path = make_test_nifti(tmp_path / "signed.nii")
    private_key, cert = generate_keypair("NIfTI Signer")
    sign_file(nii_path, private_key, cert)

    from c2pa_health_imaging.crypto.trust import TrustPolicy

    result = verify_file(
        nii_path,
        trust_policy=TrustPolicy.from_certificates([cert], require_trusted_signer=True),
    )
    assert result.status == VerificationStatus.VALID
    assert result.signer_subject == "NIfTI Signer"


def test_verify_invalid_when_sidecar_signature_tampered(tmp_path: Path):
    nii_path = make_test_nifti(tmp_path / "signed.nii")
    private_key, cert = generate_keypair("NIfTI Signer")
    sidecar = sign_file(nii_path, private_key, cert)
    payload = sidecar.read_text(encoding="utf-8")
    sidecar.write_text(payload.replace("a", "b", 1), encoding="utf-8")

    result = verify_file(nii_path, sidecar=sidecar)
    assert result.status in {VerificationStatus.INVALID, VerificationStatus.CANNOT_VERIFY}


def test_verify_invalid_when_voxels_change(tmp_path: Path):
    nii_path = make_test_nifti(tmp_path / "original.nii")
    private_key, cert = generate_keypair("NIfTI Signer")
    sign_file(nii_path, private_key, cert)

    data = nib.load(str(nii_path)).get_fdata()
    data[0, 0, 0] = 999
    nib.save(nib.Nifti1Image(data, np.eye(4)), str(nii_path))

    result = verify_file(nii_path)
    assert result.status == VerificationStatus.INVALID


def test_verify_cannot_verify_without_sidecar(tmp_path: Path):
    nii_path = make_test_nifti(tmp_path / "unsigned.nii")
    result = verify_file(nii_path)
    assert result.status == VerificationStatus.CANNOT_VERIFY
