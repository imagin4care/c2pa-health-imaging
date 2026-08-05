from __future__ import annotations

from pathlib import Path

from c2pa_health_imaging.binding import VerificationStatus
from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings
from c2pa_health_imaging.dicom.signature import sign_file, verify_file
from cryptography import x509

from c2pa_health_enterprise.pki.ca import ManagedCertificateAuthority, RevocationReason


def test_issued_credential_chains_to_org_root(managed_ca: ManagedCertificateAuthority):
    credential = managed_ca.issue_device_credential("ct-scanner-01")
    assert "ct-scanner-01" in credential.certificate.subject.rfc4514_string()
    assert len(credential.certificate_chain) == 3
    root = credential.certificate_chain[-1]
    assert root.subject == root.issuer  # self-signed organizational root
    assert managed_ca.trust_anchor_pem().startswith("-----BEGIN CERTIFICATE-----")


def test_device_credential_signs_trusted_manifest(
    managed_ca: ManagedCertificateAuthority,
    dicom_file: Path,
    trust_anchor_file: Path,
):
    credential = managed_ca.issue_device_credential("mri-suite-02")
    sign_file(
        dicom_file,
        credential.private_key,
        credential.certificate,
        cert_chain=credential.certificate_chain,
    )
    result = verify_file(
        dicom_file,
        trust_settings=build_c2pa_trust_settings(trust_cert=[trust_anchor_file]),
    )
    assert result.status == VerificationStatus.VALID
    assert result.signer_subject == "mri-suite-02"


def test_rotation_revokes_previous_credential(managed_ca: ManagedCertificateAuthority):
    original = managed_ca.issue_device_credential("edge-03")
    replacement = managed_ca.rotate_device_credential(original)
    assert replacement.device_id == "edge-03"
    assert replacement.serial_number != original.serial_number
    assert managed_ca.is_revoked(original.serial_number)
    assert not managed_ca.is_revoked(replacement.serial_number)


def test_crl_lists_revoked_serials(managed_ca: ManagedCertificateAuthority):
    credential = managed_ca.issue_device_credential("edge-04")
    managed_ca.revoke(credential.serial_number, RevocationReason.KEY_COMPROMISE)
    crl = x509.load_pem_x509_crl(managed_ca.crl_pem())
    assert crl.get_revoked_certificate_by_serial_number(credential.serial_number) is not None
