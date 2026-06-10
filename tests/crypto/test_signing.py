from c2pa_health_imaging.crypto.keys import generate_keypair
from c2pa_health_imaging.crypto.signing import (
    cert_fingerprint,
    cert_subject,
    sign_claim,
    verify_signature,
)


def test_sign_and_verify_round_trip():
    private_key, cert = generate_keypair("Round Trip Signer")
    claim = b"test-claim-bytes"

    signature = sign_claim(claim, private_key)
    assert verify_signature(claim, signature, cert) is True


def test_tampered_claim_fails_verification():
    private_key, cert = generate_keypair("Tamper Signer")
    claim = b"original-claim"
    signature = sign_claim(claim, private_key)

    assert verify_signature(b"tampered-claim", signature, cert) is False


def test_wrong_certificate_fails_verification():
    private_key, _cert = generate_keypair("Signer A")
    _other_key, other_cert = generate_keypair("Signer B")
    claim = b"claim"
    signature = sign_claim(claim, private_key)

    assert verify_signature(claim, signature, other_cert) is False


def test_cert_subject_and_fingerprint():
    _private_key, cert = generate_keypair("Fingerprint Signer")
    assert cert_subject(cert) == "Fingerprint Signer"
    assert len(cert_fingerprint(cert)) == 64
