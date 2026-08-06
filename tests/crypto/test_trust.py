from pathlib import Path

import numpy as np
import pytest

from c2pa_health_imaging.binding import VerificationStatus
from c2pa_health_imaging.crypto.keys import (
    KeyMaterial,
    generate_keypair,
    load_private_key,
    save_certificate,
    save_private_key,
)
from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings
from c2pa_health_imaging.dicom.signature import sign_file, verify_file
from c2pa_health_imaging.process_chain import parse_process_arg
from c2pa_health_imaging.process_validation import ProcessChainValidationError
from tests.dicom.helpers import make_test_dataset, save_test_dataset


def test_trust_settings_reject_unknown_signer(tmp_path: Path, c2pa_signer_material: KeyMaterial):
    dcm = tmp_path / "test.dcm"
    save_test_dataset(make_test_dataset(np.array([[1, 2]], dtype=np.uint16)), str(dcm))
    sign_file(
        dcm,
        c2pa_signer_material.private_key,
        c2pa_signer_material.certificate,
        cert_chain=c2pa_signer_material.certificate_chain,
    )

    _private_key, unrelated_cert = generate_keypair("Unrelated Signer")
    unrelated_path = tmp_path / "unrelated.pem"
    save_certificate(unrelated_cert, unrelated_path)
    result = verify_file(
        dcm,
        trust_settings=build_c2pa_trust_settings(trust_cert=[unrelated_path], allow_untrusted=False),
    )
    assert result.status == VerificationStatus.UNTRUSTED


def test_trust_settings_accept_registered_signer(
    tmp_path: Path,
    c2pa_signer_material: KeyMaterial,
    c2pa_trust_bundle: Path,
):
    dcm = tmp_path / "test.dcm"
    save_test_dataset(make_test_dataset(np.array([[1, 2]], dtype=np.uint16)), str(dcm))
    sign_file(
        dcm,
        c2pa_signer_material.private_key,
        c2pa_signer_material.certificate,
        cert_chain=c2pa_signer_material.certificate_chain,
    )

    result = verify_file(
        dcm,
        trust_settings=build_c2pa_trust_settings(trust_cert=[c2pa_trust_bundle], allow_untrusted=False),
    )
    assert result.status == VerificationStatus.VALID


def test_process_chain_blocks_phi_parameter():
    with pytest.raises(ProcessChainValidationError):
        parse_process_arg("name=acquire;param.patient_id=12345")


def test_encrypted_private_key_round_trip(tmp_path):
    private_key, _cert = generate_keypair("Encrypted Key Signer")
    key_path = tmp_path / "encrypted.key"
    save_private_key(private_key, key_path, password="secret-pass")
    loaded = load_private_key(key_path, password="secret-pass")
    assert loaded is not None
