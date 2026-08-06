from c2pa_health_imaging.crypto.keys import generate_keypair
from c2pa_health_imaging.crypto.signing import (
    cert_fingerprint,
    cert_subject,
)


def test_cert_subject_and_fingerprint():
    _private_key, cert = generate_keypair("Fingerprint Signer")
    assert cert_subject(cert) == "Fingerprint Signer"
    assert len(cert_fingerprint(cert)) == 64
