from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pydicom
from cryptography.hazmat.primitives import serialization
from pydicom.dataset import Dataset
from pydicom.sequence import Sequence as DicomSequence
from pydicom.tag import Tag
from pydicom.uid import UID, generate_uid

from c2pa_health_imaging.binding import (
    CannotDecode,
    VerificationResult,
    VerificationStatus,
    binding_hash,
)
from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.crypto.signing import (
    cert_fingerprint,
    cert_subject,
    sign_claim,
    verify_signature,
)
from c2pa_health_imaging.crypto.timestamp import Timestamper, evaluate_timestamp
from c2pa_health_imaging.crypto.trust import TrustPolicy, validate_signer_certificate
from c2pa_health_imaging.dicom.loader import extract_binding_data
from c2pa_health_imaging.manifest import (
    TIMESTAMP_KIND_RFC3161,
    TIMESTAMP_KIND_SELF_ASSERTED,
    Manifest,
    build_manifest,
)
from c2pa_health_imaging.process_chain import ProcessChain

# Private creator for embedded manifest JSON
PRIVATE_GROUP = 0x0011
PRIVATE_CREATOR = "C2PA Health Imaging"
MANIFEST_ELEMENT = 0x10
SIGNATURE_ELEMENT = 0x11
CERT_ELEMENT = 0x12
TIMESTAMP_ELEMENT = 0x13

MAC_ALGORITHM_OID = UID("1.2.840.10065.1.12.1.1")  # SHA-256


def _private_block(ds: pydicom.Dataset, create: bool = False):
    return ds.private_block(PRIVATE_GROUP, PRIVATE_CREATOR, create=create)


def _store_manifest(
    ds: pydicom.Dataset,
    manifest: Manifest,
    signature: bytes,
    cert_pem: bytes,
) -> str:
    """Store manifest, signature, and certificate in a private block."""
    claim = manifest.canonical_bytes().decode("utf-8")
    block = _private_block(ds, create=True)
    block.add_new(MANIFEST_ELEMENT, "UT", claim)
    block.add_new(SIGNATURE_ELEMENT, "UT", signature.hex())
    block.add_new(CERT_ELEMENT, "UT", cert_pem.decode("utf-8"))
    return claim


def _store_timestamp(ds: pydicom.Dataset, token_der: bytes) -> None:
    block = _private_block(ds, create=True)
    block.add_new(TIMESTAMP_ELEMENT, "UT", token_der.hex())


def _read_timestamp_blob(ds: pydicom.Dataset) -> bytes | None:
    try:
        block = _private_block(ds)
        tag = block.get_tag(TIMESTAMP_ELEMENT)
        raw = ds[tag].value
        if isinstance(raw, str):
            return bytes.fromhex(raw)
        if isinstance(raw, bytes):
            return raw
        return None
    except (KeyError, AttributeError, ValueError):
        return None


def _read_signature_blob(ds: pydicom.Dataset) -> bytes | None:
    try:
        block = _private_block(ds)
        tag = block.get_tag(SIGNATURE_ELEMENT)
        raw = ds[tag].value
        if isinstance(raw, str):
            return bytes.fromhex(raw)
        if isinstance(raw, bytes):
            return raw
        return None
    except (KeyError, AttributeError, ValueError):
        return None


def _read_certificate_blob(ds: pydicom.Dataset) -> bytes | None:
    try:
        block = _private_block(ds)
        tag = block.get_tag(CERT_ELEMENT)
        raw = ds[tag].value
        if isinstance(raw, str):
            return raw.encode("utf-8")
        if isinstance(raw, bytes):
            return raw
        return None
    except (KeyError, AttributeError):
        return None


def _read_manifest(ds: pydicom.Dataset) -> tuple[Manifest, bytes] | None:
    try:
        block = _private_block(ds)
        tag = block.get_tag(MANIFEST_ELEMENT)
        raw = ds[tag].value
        if raw is None:
            return None
        claim = raw.encode("utf-8") if isinstance(raw, str) else raw
        return Manifest.from_json(raw), claim
    except (KeyError, AttributeError, ValueError, json.JSONDecodeError):
        return None


def _build_digital_signature_item(
    manifest: Manifest,
    signature: bytes,
    cert_pem: bytes,
) -> Dataset:
    item = Dataset()
    item.add_new(Tag(0x0400, 0x0100), "UI", generate_uid())
    item.add_new(Tag(0x0400, 0x0105), "DT", datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"))
    item.add_new(Tag(0x0400, 0x0110), "CS", "X509")
    item.add_new(Tag(0x0400, 0x0305), "OB", cert_pem)
    item.add_new(Tag(0x0400, 0x0120), "OB", signature)

    mac_item = Dataset()
    mac_item.MACIDNumber = 1
    mac_item.MACCalculationTransferSyntaxUID = pydicom.uid.ExplicitVRLittleEndian
    mac_item.MACAlgorithm = "SHA256"
    mac_item.DataElementsSigned = [(PRIVATE_GROUP << 16) | MANIFEST_ELEMENT]
    # Custom binding reference bytes — not a DICOM PS3.15 MAC over data elements.
    mac_item.MAC = bytes.fromhex(manifest.binding_hash)

    item.MACParametersSequence = DicomSequence([mac_item])
    return item


def _profile_for_manifest(manifest: Manifest) -> BindingProfile:
    if manifest.binding_keywords is None:
        return BindingProfile.legacy_default()
    return BindingProfile.from_keywords(manifest.binding_keywords)


def sign_dataset(
    ds: pydicom.Dataset,
    private_key,
    cert,
    process_chain: ProcessChain | None = None,
    binding_profile: BindingProfile | None = None,
    timestamper: Timestamper | None = None,
) -> pydicom.Dataset:
    profile = binding_profile or BindingProfile()
    pixels, metadata = extract_binding_data(ds, profile=profile)
    digest = binding_hash(pixels, metadata)
    chain = process_chain or ProcessChain()
    subject = cert_subject(cert)
    timestamp_kind = (
        TIMESTAMP_KIND_RFC3161 if timestamper is not None else TIMESTAMP_KIND_SELF_ASSERTED
    )
    manifest = build_manifest(
        file_format="dicom",
        binding_hash=digest,
        process_chain=chain,
        signer_subject=subject,
        binding_keywords=list(profile.resolved_keywords()),
        timestamp_kind=timestamp_kind,
    )
    signature = sign_claim(manifest.canonical_bytes(), private_key)
    cert_pem = cert.public_bytes(encoding=serialization.Encoding.PEM)

    _store_manifest(ds, manifest, signature, cert_pem)
    if timestamper is not None:
        _store_timestamp(ds, timestamper(signature))
    sig_item = _build_digital_signature_item(manifest, signature, cert_pem)
    ds.DigitalSignaturesSequence = DicomSequence([sig_item])
    return ds


def verify_dataset(
    ds: pydicom.Dataset,
    trust_policy: TrustPolicy | None = None,
    tsa_certs: list | None = None,
) -> VerificationResult:
    manifest_data = _read_manifest(ds)
    if manifest_data is None:
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format="dicom",
            error="No embedded manifest found",
        )

    sig_seq = getattr(ds, "DigitalSignaturesSequence", None)
    if not sig_seq:
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format="dicom",
            error="No DigitalSignaturesSequence found",
        )

    manifest, claim_bytes = manifest_data
    sig_item = sig_seq[0]
    cert_pem = _read_certificate_blob(ds) or getattr(sig_item, "CertificateOfSigner", None)
    signature = _read_signature_blob(ds) or getattr(sig_item, "Signature", None)
    if not cert_pem or not signature:
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format="dicom",
            error="Incomplete digital signature data",
        )

    from cryptography import x509

    cert = x509.load_pem_x509_certificate(cert_pem)
    trust_result = validate_signer_certificate(cert, trust_policy)
    if not trust_result.trusted:
        return VerificationResult(
            status=VerificationStatus.UNTRUSTED,
            format="dicom",
            expected_binding_hash=manifest.binding_hash,
            signer_subject=cert_subject(cert),
            signer_fingerprint=cert_fingerprint(cert),
            process_chain=manifest.process_chain.to_list(),
            error=trust_result.error,
        )

    sig_ok = verify_signature(claim_bytes, signature, cert)
    if not sig_ok:
        return VerificationResult(
            status=VerificationStatus.INVALID,
            format="dicom",
            expected_binding_hash=manifest.binding_hash,
            signer_subject=cert_subject(cert),
            signer_fingerprint=cert_fingerprint(cert),
            process_chain=manifest.process_chain.to_list(),
            error="Signature verification failed",
        )

    profile = _profile_for_manifest(manifest)

    try:
        pixels, metadata = extract_binding_data(ds, profile=profile)
        actual_hash = binding_hash(pixels, metadata)
    except CannotDecode as exc:
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format="dicom",
            expected_binding_hash=manifest.binding_hash,
            signer_subject=cert_subject(cert),
            signer_fingerprint=cert_fingerprint(cert),
            process_chain=manifest.process_chain.to_list(),
            error=str(exc),
        )

    status = (
        VerificationStatus.VALID
        if actual_hash == manifest.binding_hash
        else VerificationStatus.INVALID
    )

    ts = evaluate_timestamp(
        timestamp_kind=manifest.timestamp_kind,
        asserted_timestamp=manifest.timestamp,
        signature=signature,
        token_der=_read_timestamp_blob(ds),
        tsa_certs=tsa_certs,
    )
    error = None
    if status == VerificationStatus.VALID and ts.error is not None:
        status = VerificationStatus.INVALID
        error = ts.error

    return VerificationResult(
        status=status,
        binding_hash=actual_hash,
        expected_binding_hash=manifest.binding_hash,
        signer_subject=cert_subject(cert),
        signer_fingerprint=cert_fingerprint(cert),
        process_chain=manifest.process_chain.to_list(),
        format="dicom",
        timestamp=ts.timestamp,
        timestamp_kind=ts.kind,
        timestamp_authority=ts.authority,
        timestamp_verified=ts.verified,
        error=error,
    )


def inspect_dataset(ds: pydicom.Dataset) -> dict[str, Any] | None:
    manifest_data = _read_manifest(ds)
    if not manifest_data:
        return None
    info = manifest_data[0].to_dict()
    token = _read_timestamp_blob(ds)
    if token is not None:
        from c2pa_health_imaging.crypto.timestamp import TimestampError, parse_timestamp_token

        try:
            info["timestamp_token"] = parse_timestamp_token(token).to_dict()
        except TimestampError:
            info["timestamp_token"] = {"error": "unparseable timestamp token"}
    return info
