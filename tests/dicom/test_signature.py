
import numpy as np
import pydicom
from cryptography.hazmat.primitives import serialization
from pydicom.sequence import Sequence as DicomSequence

from c2pa_health_imaging.binding import VerificationStatus, binding_hash
from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.crypto.keys import generate_keypair
from c2pa_health_imaging.crypto.signing import cert_subject, sign_claim
from c2pa_health_imaging.dicom.loader import extract_binding_data
from c2pa_health_imaging.dicom.signature import (
    _build_digital_signature_item,
    _read_timestamp_blob,
    _store_manifest,
    inspect_dataset,
    sign_dataset,
    verify_dataset,
)
from c2pa_health_imaging.manifest import build_manifest
from c2pa_health_imaging.process_chain import ProcessAction, ProcessChain
from tests.dicom.helpers import make_test_dataset
from tests.timestamp_helpers import local_timestamper


def _legacy_ct_profile() -> BindingProfile:
    return BindingProfile(
        additional_keywords=(
            "RescaleSlope",
            "RescaleIntercept",
            "PixelSpacing",
        )
    )


def _sign_legacy_style(ds: pydicom.Dataset, private_key, cert) -> pydicom.Dataset:
    profile = BindingProfile.legacy_default()
    pixels, metadata = extract_binding_data(ds, profile=profile)
    digest = binding_hash(pixels, metadata)
    manifest = build_manifest(
        file_format="dicom",
        binding_hash=digest,
        process_chain=ProcessChain(),
        signer_subject=cert_subject(cert),
    )
    signature = sign_claim(manifest.canonical_bytes(), private_key)
    cert_pem = cert.public_bytes(encoding=serialization.Encoding.PEM)
    _store_manifest(ds, manifest, signature, cert_pem)
    sig_item = _build_digital_signature_item(manifest, signature, cert_pem)
    ds.DigitalSignaturesSequence = DicomSequence([sig_item])
    return ds


def test_sign_and_verify_round_trip():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)
    private_key, cert = generate_keypair("DICOM Signer")
    chain = ProcessChain(actions=[ProcessAction(name="acquire", software="CT")])

    signed = sign_dataset(ds, private_key, cert, chain)
    result = verify_dataset(signed)

    assert result.status == VerificationStatus.VALID
    assert result.signer_subject == "DICOM Signer"
    assert result.process_chain[0]["name"] == "acquire"
    assert result.process_chain[0]["software"] == "CT"


def test_verify_invalid_when_pixels_change():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)
    private_key, cert = generate_keypair("DICOM Signer")
    signed = sign_dataset(ds, private_key, cert)

    tampered_pixels = np.array([[1, 2], [3, 999]], dtype=np.uint16)
    signed.PixelData = tampered_pixels.astype("<u2").tobytes()

    result = verify_dataset(signed)
    assert result.status == VerificationStatus.INVALID


def test_verify_invalid_when_signature_tampered():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)
    private_key, cert = generate_keypair("DICOM Signer")
    signed = sign_dataset(ds, private_key, cert)

    block = signed.private_block(0x0011, "C2PA Health Imaging")
    tag = block.get_tag(0x11)
    signed[tag].value = "00" * 64

    result = verify_dataset(signed)
    assert result.status == VerificationStatus.INVALID
    assert "Signature verification failed" in (result.error or "")


def test_verify_cannot_verify_without_signature():
    ds = pydicom.Dataset()
    result = verify_dataset(ds)
    assert result.status == VerificationStatus.CANNOT_VERIFY


def test_sign_and_verify_with_mandatory_only_profile():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)
    private_key, cert = generate_keypair("DICOM Signer")

    signed = sign_dataset(ds, private_key, cert, binding_profile=BindingProfile())
    result = verify_dataset(signed)

    assert result.status == VerificationStatus.VALID
    manifest = inspect_dataset(signed)
    assert manifest is not None
    assert "PixelSpacing" not in manifest["binding_keywords"]
    assert "Rows" in manifest["binding_keywords"]
    assert manifest["timestamp_kind"] == "self_asserted"


def test_sign_and_verify_with_additional_keywords():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)
    private_key, cert = generate_keypair("DICOM Signer")
    profile = _legacy_ct_profile()

    signed = sign_dataset(ds, private_key, cert, binding_profile=profile)
    result = verify_dataset(signed)

    assert result.status == VerificationStatus.VALID
    manifest = inspect_dataset(signed)
    assert manifest is not None
    assert "PixelSpacing" in manifest["binding_keywords"]
    assert "RescaleSlope" in manifest["binding_keywords"]


def test_verify_legacy_manifest_without_binding_keywords():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)
    private_key, cert = generate_keypair("DICOM Signer")

    signed = _sign_legacy_style(ds, private_key, cert)
    result = verify_dataset(signed)

    assert result.status == VerificationStatus.VALID
    manifest = inspect_dataset(signed)
    assert manifest is not None
    assert "binding_keywords" not in manifest


def test_sign_and_verify_dicom_with_rfc3161():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)
    private_key, cert = generate_keypair("DICOM Signer")
    tsa_key, tsa_cert = generate_keypair("DICOM TSA")

    signed = sign_dataset(
        ds, private_key, cert, timestamper=local_timestamper(tsa_key, tsa_cert)
    )
    result = verify_dataset(signed, tsa_certs=[tsa_cert])

    assert result.status == VerificationStatus.VALID
    assert result.timestamp_kind == "rfc3161"
    assert result.timestamp_verified is True
    assert "DICOM TSA" in result.timestamp_authority

    manifest = inspect_dataset(signed)
    assert manifest["timestamp_kind"] == "rfc3161"
    assert manifest["timestamp_token"]["hash_algorithm"] == "sha256"


def test_rfc3161_invalid_when_token_stripped():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)
    private_key, cert = generate_keypair("DICOM Signer")
    tsa_key, tsa_cert = generate_keypair("DICOM TSA")

    signed = sign_dataset(
        ds, private_key, cert, timestamper=local_timestamper(tsa_key, tsa_cert)
    )
    # Strip the stored timestamp token; the signed claim still says rfc3161.
    block = signed.private_block(0x0011, "C2PA Health Imaging")
    del signed[block.get_tag(0x13)]
    assert _read_timestamp_blob(signed) is None

    result = verify_dataset(signed)
    assert result.status == VerificationStatus.INVALID
    assert "RFC 3161" in result.error
