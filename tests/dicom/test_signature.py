from pathlib import Path

import numpy as np
import pytest

from c2pa_health_imaging.binding import VerificationStatus
from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.c2pa_manifest import manifest_path
from c2pa_health_imaging.crypto.keys import KeyMaterial
from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings
from c2pa_health_imaging.dicom.signature import inspect_file, sign_file, verify_file
from c2pa_health_imaging.process_chain import ProcessAction, ProcessChain
from tests.dicom.helpers import make_test_dataset, save_test_dataset


@pytest.fixture()
def signer_material(c2pa_signer_material: KeyMaterial, c2pa_trust_bundle: Path):
    return c2pa_signer_material, c2pa_trust_bundle


def test_sign_and_verify_round_trip(tmp_path: Path, signer_material):
    material, trust_path = signer_material
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    dcm = tmp_path / "test.dcm"
    save_test_dataset(make_test_dataset(pixels), str(dcm))
    chain = ProcessChain(actions=[ProcessAction(name="opened", software="CT")])

    sign_file(
        dcm,
        material.private_key,
        material.certificate,
        chain,
        cert_chain=material.certificate_chain,
    )
    result = verify_file(dcm, trust_settings=build_c2pa_trust_settings(trust_cert=[trust_path]))

    assert result.status == VerificationStatus.VALID
    assert result.process_chain[0]["name"] == "opened"
    assert result.process_chain[0]["software"] == "CT"
    assert manifest_path(dcm).exists()


def test_verify_invalid_when_pixels_change(tmp_path: Path, signer_material):
    material, trust_path = signer_material
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    dcm = tmp_path / "test.dcm"
    ds = make_test_dataset(pixels)
    save_test_dataset(ds, str(dcm))
    sign_file(
        dcm,
        material.private_key,
        material.certificate,
        cert_chain=material.certificate_chain,
    )

    ds.PixelData = np.array([[1, 2], [3, 999]], dtype=np.uint16).astype("<u2").tobytes()
    save_test_dataset(ds, str(dcm))

    result = verify_file(dcm, trust_settings=build_c2pa_trust_settings(trust_cert=[trust_path]))
    assert result.status == VerificationStatus.INVALID


def test_verify_invalid_when_manifest_tampered(tmp_path: Path, signer_material):
    material, trust_path = signer_material
    dcm = tmp_path / "test.dcm"
    save_test_dataset(make_test_dataset(np.array([[1, 2], [3, 4]], dtype=np.uint16)), str(dcm))
    manifest = sign_file(
        dcm,
        material.private_key,
        material.certificate,
        cert_chain=material.certificate_chain,
    )
    manifest.write_bytes(manifest.read_bytes().replace(b"a", b"b", 1))

    result = verify_file(dcm, trust_settings=build_c2pa_trust_settings(trust_cert=[trust_path]))
    assert result.status in {
        VerificationStatus.INVALID,
        VerificationStatus.UNTRUSTED,
        VerificationStatus.CANNOT_VERIFY,
    }


def test_verify_cannot_verify_without_manifest(tmp_path: Path):
    dcm = tmp_path / "unsigned.dcm"
    save_test_dataset(make_test_dataset(np.array([[1, 2]], dtype=np.uint16)), str(dcm))
    result = verify_file(dcm)
    assert result.status == VerificationStatus.CANNOT_VERIFY


def test_sign_and_verify_with_mandatory_only_profile(tmp_path: Path, signer_material):
    material, trust_path = signer_material
    dcm = tmp_path / "test.dcm"
    save_test_dataset(make_test_dataset(np.array([[1, 2], [3, 4]], dtype=np.uint16)), str(dcm))
    sign_file(
        dcm,
        material.private_key,
        material.certificate,
        binding_profile=BindingProfile(),
        cert_chain=material.certificate_chain,
    )
    result = verify_file(dcm, trust_settings=build_c2pa_trust_settings(trust_cert=[trust_path]))
    assert result.status == VerificationStatus.VALID
    manifest = inspect_file(dcm)
    assert manifest is not None
    assert "PixelSpacing" not in manifest["binding_keywords"]
    assert "Rows" in manifest["binding_keywords"]
    assert manifest["timestamp_kind"] == "self_asserted"


def test_sign_and_verify_with_additional_keywords(tmp_path: Path, signer_material):
    material, trust_path = signer_material
    profile = BindingProfile(
        additional_keywords=("RescaleSlope", "RescaleIntercept", "PixelSpacing")
    )
    dcm = tmp_path / "test.dcm"
    save_test_dataset(make_test_dataset(np.array([[1, 2], [3, 4]], dtype=np.uint16)), str(dcm))
    sign_file(
        dcm,
        material.private_key,
        material.certificate,
        binding_profile=profile,
        cert_chain=material.certificate_chain,
    )
    result = verify_file(dcm, trust_settings=build_c2pa_trust_settings(trust_cert=[trust_path]))
    assert result.status == VerificationStatus.VALID
    manifest = inspect_file(dcm)
    assert manifest is not None
    assert "PixelSpacing" in manifest["binding_keywords"]
    assert "RescaleSlope" in manifest["binding_keywords"]
