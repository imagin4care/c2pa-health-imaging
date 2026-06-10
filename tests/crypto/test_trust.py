from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from c2pa_health_imaging.binding import VerificationStatus
from c2pa_health_imaging.crypto.keys import generate_keypair, load_private_key, save_private_key
from c2pa_health_imaging.crypto.trust import TrustPolicy, validate_signer_certificate
from c2pa_health_imaging.dicom.signature import sign_dataset, verify_dataset
from c2pa_health_imaging.process_chain import parse_process_arg
from c2pa_health_imaging.process_validation import ProcessChainValidationError
from tests.dicom.helpers import make_test_dataset


def test_trust_policy_rejects_unknown_signer():
    private_key, cert = generate_keypair("Unknown Signer")
    other_key, other_cert = generate_keypair("Other Signer")
    ds = sign_dataset(make_test_dataset(np.array([[1, 2]], dtype=np.uint16)), private_key, cert)

    policy = TrustPolicy.from_certificates([other_cert], require_trusted_signer=True)
    result = verify_dataset(ds, trust_policy=policy)
    assert result.status == VerificationStatus.UNTRUSTED


def test_trust_policy_accepts_registered_signer():
    private_key, cert = generate_keypair("Known Signer")
    ds = sign_dataset(make_test_dataset(np.array([[1, 2]], dtype=np.uint16)), private_key, cert)

    policy = TrustPolicy.from_certificates([cert], require_trusted_signer=True)
    result = verify_dataset(ds, trust_policy=policy)
    assert result.status == VerificationStatus.VALID


def test_validate_signer_certificate_rejects_expired():
    private_key, cert = generate_keypair("Expired Signer", validity_days=1)
    expired_now = datetime.now(timezone.utc) + timedelta(days=2)
    result = validate_signer_certificate(cert, TrustPolicy(), now=expired_now)
    assert result.trusted is False
    assert "expired" in (result.error or "").lower()


def test_process_chain_blocks_phi_parameter():
    with pytest.raises(ProcessChainValidationError):
        parse_process_arg("name=acquire;param.patient_id=12345")


def test_encrypted_private_key_round_trip(tmp_path):
    private_key, _cert = generate_keypair("Encrypted Key Signer")
    key_path = tmp_path / "encrypted.key"
    save_private_key(private_key, key_path, password="secret-pass")
    loaded = load_private_key(key_path, password="secret-pass")
    assert loaded is not None
