from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from cryptography.hazmat.primitives import serialization

from c2pa_health_imaging.binding import (
    CannotDecode,
    VerificationResult,
    VerificationStatus,
    binding_hash,
)
from c2pa_health_imaging.crypto.signing import (
    cert_fingerprint,
    cert_subject,
    sign_claim,
    verify_signature,
)
from c2pa_health_imaging.crypto.timestamp import Timestamper, evaluate_timestamp
from c2pa_health_imaging.crypto.trust import TrustPolicy, validate_signer_certificate
from c2pa_health_imaging.manifest import (
    TIMESTAMP_KIND_RFC3161,
    TIMESTAMP_KIND_SELF_ASSERTED,
    Manifest,
    build_manifest,
)
from c2pa_health_imaging.nifti.loader import extract_binding_data, sidecar_path
from c2pa_health_imaging.process_chain import ProcessChain


def _sidecar_payload(
    manifest: Manifest,
    signature: bytes,
    cert,
    timestamp_token: bytes | None = None,
) -> dict[str, Any]:
    payload = {
        "manifest": manifest.to_dict(),
        "signature": signature.hex(),
        "certificate": cert.public_bytes(encoding=serialization.Encoding.PEM).decode("utf-8"),
    }
    if timestamp_token is not None:
        payload["timestamp_token"] = timestamp_token.hex()
    return payload


def write_sidecar(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, sort_keys=True, indent=2), encoding="utf-8")


def read_sidecar(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def sign_file(
    file_path: str | Path,
    private_key,
    cert,
    process_chain: ProcessChain | None = None,
    out_sidecar: str | Path | None = None,
    timestamper: Timestamper | None = None,
) -> Path:
    file_path = Path(file_path)
    pixels, metadata = extract_binding_data(file_path)
    digest = binding_hash(pixels, metadata)
    chain = process_chain or ProcessChain()
    subject = cert_subject(cert)
    timestamp_kind = (
        TIMESTAMP_KIND_RFC3161 if timestamper is not None else TIMESTAMP_KIND_SELF_ASSERTED
    )
    manifest = build_manifest(
        file_format="nifti",
        binding_hash=digest,
        process_chain=chain,
        signer_subject=subject,
        timestamp_kind=timestamp_kind,
    )
    signature = sign_claim(manifest.canonical_bytes(), private_key)
    timestamp_token = timestamper(signature) if timestamper is not None else None
    payload = _sidecar_payload(manifest, signature, cert, timestamp_token)
    target = Path(out_sidecar) if out_sidecar else sidecar_path(file_path)
    write_sidecar(target, payload)
    return target


def verify_file(
    file_path: str | Path,
    sidecar: str | Path | None = None,
    trust_policy: TrustPolicy | None = None,
    tsa_certs: list | None = None,
) -> VerificationResult:
    file_path = Path(file_path)
    sidecar_file = Path(sidecar) if sidecar else sidecar_path(file_path)

    if not sidecar_file.exists():
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format="nifti",
            error=f"Sidecar not found: {sidecar_file}",
        )

    try:
        payload = read_sidecar(sidecar_file)
        manifest = Manifest.from_dict(payload["manifest"])
        signature = bytes.fromhex(payload["signature"])
        timestamp_token = (
            bytes.fromhex(payload["timestamp_token"]) if payload.get("timestamp_token") else None
        )
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(payload["certificate"].encode("utf-8"))
    except (KeyError, ValueError, json.JSONDecodeError) as exc:
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format="nifti",
            error=f"Invalid sidecar: {exc}",
        )

    trust_result = validate_signer_certificate(cert, trust_policy)
    if not trust_result.trusted:
        return VerificationResult(
            status=VerificationStatus.UNTRUSTED,
            format="nifti",
            expected_binding_hash=manifest.binding_hash,
            signer_subject=cert_subject(cert),
            signer_fingerprint=cert_fingerprint(cert),
            process_chain=manifest.process_chain.to_list(),
            error=trust_result.error,
        )

    if not verify_signature(manifest.canonical_bytes(), signature, cert):
        return VerificationResult(
            status=VerificationStatus.INVALID,
            format="nifti",
            expected_binding_hash=manifest.binding_hash,
            signer_subject=cert_subject(cert),
            signer_fingerprint=cert_fingerprint(cert),
            process_chain=manifest.process_chain.to_list(),
            error="Signature verification failed",
        )

    try:
        pixels, metadata = extract_binding_data(file_path)
        actual_hash = binding_hash(pixels, metadata)
    except CannotDecode as exc:
        return VerificationResult(
            status=VerificationStatus.CANNOT_VERIFY,
            format="nifti",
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
        token_der=timestamp_token,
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
        format="nifti",
        timestamp=ts.timestamp,
        timestamp_kind=ts.kind,
        timestamp_authority=ts.authority,
        timestamp_verified=ts.verified,
        error=error,
    )


def inspect_file(file_path: str | Path, sidecar: str | Path | None = None) -> dict[str, Any] | None:
    sidecar_file = Path(sidecar) if sidecar else sidecar_path(file_path)
    if not sidecar_file.exists():
        return None
    payload = read_sidecar(sidecar_file)
    info = payload.get("manifest")
    if info is not None and payload.get("timestamp_token"):
        from c2pa_health_imaging.crypto.timestamp import TimestampError, parse_timestamp_token

        try:
            info = dict(info)
            info["timestamp_token"] = parse_timestamp_token(
                bytes.fromhex(payload["timestamp_token"])
            ).to_dict()
        except (TimestampError, ValueError):
            info = dict(info)
            info["timestamp_token"] = {"error": "unparseable timestamp token"}
    return info
