import gzip
import shutil
from pathlib import Path

import nibabel as nib
import numpy as np
import pytest

from c2pa_health_imaging.binding import VerificationStatus, binding_hash
from c2pa_health_imaging.c2pa_manifest import manifest_path
from c2pa_health_imaging.crypto.keys import KeyMaterial
from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings
from c2pa_health_imaging.nifti.loader import extract_binding_data
from c2pa_health_imaging.nifti.signature import sign_file, verify_file
from tests.nifti.helpers import make_test_nifti


@pytest.fixture()
def signer_material(c2pa_signer_material: KeyMaterial, c2pa_trust_bundle: Path):
    return c2pa_signer_material, c2pa_trust_bundle


def test_nii_and_nii_gz_share_binding_hash(tmp_path: Path):
    nii_path = make_test_nifti(tmp_path / "volume.nii")
    gz_path = tmp_path / "volume.nii.gz"
    with open(nii_path, "rb") as src, gzip.open(gz_path, "wb") as dst:
        shutil.copyfileobj(src, dst)

    pixels_a, meta_a = extract_binding_data(nii_path)
    pixels_b, meta_b = extract_binding_data(gz_path)

    assert binding_hash(pixels_a, meta_a) == binding_hash(pixels_b, meta_b)


def test_sign_and_verify_nifti(tmp_path: Path, signer_material):
    material, trust_path = signer_material
    nii_path = make_test_nifti(tmp_path / "signed.nii")
    sign_file(
        nii_path,
        material.private_key,
        material.certificate,
        cert_chain=material.certificate_chain,
    )

    result = verify_file(
        nii_path,
        trust_settings=build_c2pa_trust_settings(trust_cert=[trust_path]),
    )
    assert result.status == VerificationStatus.VALID
    assert manifest_path(nii_path).exists()


def test_verify_invalid_when_manifest_tampered(tmp_path: Path, signer_material):
    material, trust_path = signer_material
    nii_path = make_test_nifti(tmp_path / "signed.nii")
    manifest = sign_file(
        nii_path,
        material.private_key,
        material.certificate,
        cert_chain=material.certificate_chain,
    )
    manifest.write_bytes(manifest.read_bytes().replace(b"a", b"b", 1))

    result = verify_file(nii_path, trust_settings=build_c2pa_trust_settings(trust_cert=[trust_path]))
    assert result.status in {
        VerificationStatus.INVALID,
        VerificationStatus.UNTRUSTED,
        VerificationStatus.CANNOT_VERIFY,
    }


def test_verify_invalid_when_voxels_change(tmp_path: Path, signer_material):
    material, trust_path = signer_material
    nii_path = make_test_nifti(tmp_path / "original.nii")
    sign_file(
        nii_path,
        material.private_key,
        material.certificate,
        cert_chain=material.certificate_chain,
    )

    data = nib.load(str(nii_path)).get_fdata()
    data[0, 0, 0] = 999
    nib.save(nib.Nifti1Image(data, np.eye(4)), str(nii_path))

    result = verify_file(nii_path, trust_settings=build_c2pa_trust_settings(trust_cert=[trust_path]))
    assert result.status == VerificationStatus.INVALID


def test_verify_cannot_verify_without_manifest(tmp_path: Path):
    nii_path = make_test_nifti(tmp_path / "unsigned.nii")
    result = verify_file(nii_path)
    assert result.status == VerificationStatus.CANNOT_VERIFY
