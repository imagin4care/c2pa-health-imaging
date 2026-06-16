from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Annotated

import pydicom
import typer

from c2pa_health_imaging.binding import VerificationStatus
from c2pa_health_imaging.binding_profile import BindingProfile, BindingProfileError
from c2pa_health_imaging.crypto.keys import (
    generate_keypair,
    load_certificate,
    load_private_key,
    save_certificate,
    save_private_key,
)
from c2pa_health_imaging.crypto.timestamp import make_http_timestamper
from c2pa_health_imaging.crypto.trust import TrustPolicy
from c2pa_health_imaging.dicom.signature import inspect_dataset, sign_dataset, verify_dataset
from c2pa_health_imaging.formats import FileFormat, detect_format
from c2pa_health_imaging.nifti.signature import inspect_file, sign_file, verify_file
from c2pa_health_imaging.process_chain import ProcessChain, parse_process_arg
from c2pa_health_imaging.process_validation import ProcessChainValidationError

app = typer.Typer(help="Health imaging provenance CLI")
logger = logging.getLogger("c2pa_health_imaging.cli")

EXIT_INVALID = 1
EXIT_CANNOT_VERIFY = 2
EXIT_UNTRUSTED = 3


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def _result_to_dict(result) -> dict:
    return {
        "status": result.status.value,
        "format": result.format,
        "binding_hash": result.binding_hash,
        "expected_binding_hash": result.expected_binding_hash,
        "signer_subject": result.signer_subject,
        "signer_fingerprint": result.signer_fingerprint,
        "process_chain": result.process_chain,
        "timestamp": result.timestamp,
        "timestamp_kind": result.timestamp_kind,
        "timestamp_authority": result.timestamp_authority,
        "timestamp_verified": result.timestamp_verified,
        "error": result.error,
    }


def _exit_for_status(status: VerificationStatus) -> int:
    if status == VerificationStatus.VALID:
        return 0
    if status == VerificationStatus.INVALID:
        return EXIT_INVALID
    if status == VerificationStatus.UNTRUSTED:
        return EXIT_UNTRUSTED
    return EXIT_CANNOT_VERIFY


def _build_trust_policy(
    trust_cert: list[Path] | None,
    trust_bundle: Path | None,
    allow_untrusted: bool,
) -> TrustPolicy | None:
    if allow_untrusted:
        return TrustPolicy(require_trusted_signer=False, check_validity=True)
    certificates = []
    for path in trust_cert or []:
        certificates.append(load_certificate(path))
    if trust_bundle is not None:
        policy = TrustPolicy.load_bundle(trust_bundle, require_trusted_signer=True)
        if certificates:
            merged = set(policy.trusted_fingerprints)
            merged.update(
                TrustPolicy.from_certificates(certificates).trusted_fingerprints
            )
            return TrustPolicy.from_fingerprints(merged, require_trusted_signer=True)
        return policy
    if certificates:
        return TrustPolicy.from_certificates(certificates, require_trusted_signer=True)
    return TrustPolicy(require_trusted_signer=True, check_validity=True)


def _load_tsa_certs(
    tsa_cert: list[Path] | None,
    tsa_bundle: Path | None,
):
    from cryptography import x509

    certs = [load_certificate(path) for path in tsa_cert or []]
    if tsa_bundle is not None:
        raw = tsa_bundle.read_bytes()
        for block in raw.split(b"-----END CERTIFICATE-----"):
            block = block.strip()
            if not block:
                continue
            pem = block + b"\n-----END CERTIFICATE-----\n"
            if b"-----BEGIN CERTIFICATE-----" not in pem:
                pem = b"-----BEGIN CERTIFICATE-----\n" + pem
            certs.append(x509.load_pem_x509_certificate(pem))
    return certs or None


@app.callback()
def main(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Enable debug logging")] = False,
):
    _configure_logging(verbose)


@app.command("keygen")
def keygen(
    out_key: Annotated[Path, typer.Option("--out-key")],
    out_cert: Annotated[Path, typer.Option("--out-cert")],
    subject: Annotated[str, typer.Option("--subject")] = "Health Imaging Provenance Signer",
    password: Annotated[
        str | None, typer.Option("--password", help="Encrypt private key PEM")
    ] = None,
):
    private_key, cert = generate_keypair(subject)
    save_private_key(private_key, out_key, password=password)
    save_certificate(cert, out_cert)
    typer.echo(f"Wrote key to {out_key}")
    typer.echo(f"Wrote cert to {out_cert}")


@app.command("sign")
def sign(
    file: Annotated[Path, typer.Argument(help="DICOM or NIfTI file to sign")],
    key: Annotated[Path, typer.Option("--key", help="Private key PEM")],
    cert: Annotated[Path, typer.Option("--cert", help="Certificate PEM")],
    process: Annotated[list[str] | None, typer.Option("--process")] = None,
    out: Annotated[Path | None, typer.Option("--out")] = None,
    in_place: Annotated[
        bool, typer.Option("--in-place", help="Overwrite DICOM input file")
    ] = False,
    binding_profile: Annotated[
        Path | None, typer.Option("--binding-profile", help="JSON binding profile")
    ] = None,
    binding_keyword: Annotated[
        list[str] | None,
        typer.Option("--binding-keyword", help="Additional DICOM binding keyword"),
    ] = None,
    key_password: Annotated[str | None, typer.Option("--key-password")] = None,
    tsa_url: Annotated[
        str | None,
        typer.Option(
            "--tsa-url",
            help="RFC 3161 Time-Stamp Authority URL. Replaces the self-asserted "
            "timestamp with a trusted TSA timestamp over the signature.",
        ),
    ] = None,
    tsa_hash: Annotated[
        str, typer.Option("--tsa-hash", help="Hash algorithm for the TSA message imprint")
    ] = "sha256",
    tsa_timeout: Annotated[
        float, typer.Option("--tsa-timeout", help="TSA request timeout in seconds")
    ] = 10.0,
):
    if not file.exists():
        typer.echo(f"error: file not found: {file}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY)

    timestamper = None
    if tsa_url is not None:
        timestamper = make_http_timestamper(
            tsa_url, hash_algorithm=tsa_hash, timeout=tsa_timeout
        )

    try:
        private_key = load_private_key(key, password=key_password)
        certificate = load_certificate(cert)
    except (FileNotFoundError, ValueError, TypeError) as exc:
        typer.echo(f"error: failed to load key or certificate: {exc}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    chain = ProcessChain()
    try:
        for item in process or []:
            chain = chain.append(parse_process_arg(item))
    except (ValueError, ProcessChainValidationError) as exc:
        typer.echo(f"error: invalid --process value: {exc}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    profile = BindingProfile()
    try:
        if binding_profile is not None:
            profile = BindingProfile.load_json(binding_profile)
        if binding_keyword:
            profile = profile.with_additional_keywords(*binding_keyword)
    except (FileNotFoundError, BindingProfileError, ValueError) as exc:
        typer.echo(f"error: invalid binding profile: {exc}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    fmt = detect_format(file)
    if fmt == FileFormat.DICOM:
        if out is None and not in_place:
            typer.echo(
                "error: DICOM sign requires --out PATH or --in-place to avoid silent overwrite",
                err=True,
            )
            raise typer.Exit(code=EXIT_CANNOT_VERIFY)
        output = out or file
        try:
            ds = pydicom.dcmread(str(file), force=True)
            signed = sign_dataset(
                ds,
                private_key,
                certificate,
                chain,
                binding_profile=profile,
                timestamper=timestamper,
            )
            signed.save_as(str(output), enforce_file_format=True)
        except Exception as exc:
            typer.echo(f"error: failed to sign DICOM file: {exc}", err=True)
            logger.debug("sign failure", exc_info=True)
            raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc
        typer.echo(f"Signed DICOM written to {output}")
    elif fmt == FileFormat.NIFTI:
        try:
            sidecar = sign_file(
                file,
                private_key,
                certificate,
                chain,
                out_sidecar=out,
                timestamper=timestamper,
            )
        except Exception as exc:
            typer.echo(f"error: failed to sign NIfTI file: {exc}", err=True)
            logger.debug("sign failure", exc_info=True)
            raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc
        typer.echo(f"Signed NIfTI sidecar written to {sidecar}")
    else:
        raise typer.BadParameter(f"Unsupported file format: {file}")


@app.command("verify")
def verify(
    file: Annotated[Path, typer.Argument(help="DICOM or NIfTI file to verify")],
    trust_cert: Annotated[
        list[Path] | None, typer.Option("--trust-cert", help="Trusted signer certificate PEM")
    ] = None,
    trust_bundle: Annotated[
        Path | None, typer.Option("--trust-bundle", help="PEM bundle of trusted certificates")
    ] = None,
    allow_untrusted: Annotated[
        bool, typer.Option("--allow-untrusted", help="Skip trusted-signer enforcement")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
    sidecar: Annotated[Path | None, typer.Option("--sidecar")] = None,
    tsa_cert: Annotated[
        list[Path] | None,
        typer.Option(
            "--tsa-cert", help="Trusted TSA certificate PEM (pins the timestamp authority)"
        ),
    ] = None,
    tsa_bundle: Annotated[
        Path | None, typer.Option("--tsa-bundle", help="PEM bundle of trusted TSA certificates")
    ] = None,
):
    if not file.exists():
        typer.echo(f"error: file not found: {file}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY)

    try:
        trust_policy = _build_trust_policy(trust_cert, trust_bundle, allow_untrusted)
        tsa_certs = _load_tsa_certs(tsa_cert, tsa_bundle)
    except (FileNotFoundError, ValueError) as exc:
        typer.echo(f"error: invalid trust configuration: {exc}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    fmt = detect_format(file)
    try:
        if fmt == FileFormat.DICOM:
            ds = pydicom.dcmread(str(file), force=True)
            result = verify_dataset(ds, trust_policy=trust_policy, tsa_certs=tsa_certs)
        elif fmt == FileFormat.NIFTI:
            result = verify_file(
                file, sidecar=sidecar, trust_policy=trust_policy, tsa_certs=tsa_certs
            )
        else:
            raise typer.BadParameter(f"Unsupported file format: {file}")
    except Exception as exc:
        typer.echo(f"error: verification failed: {exc}", err=True)
        logger.debug("verify failure", exc_info=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    payload = _result_to_dict(result)
    if as_json:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.echo(f"status: {payload['status']}")
        if payload["signer_subject"]:
            typer.echo(f"signer: {payload['signer_subject']}")
        if payload["timestamp_kind"] == "rfc3161":
            verified = "verified" if payload["timestamp_verified"] else "UNVERIFIED"
            typer.echo(f"timestamp: {payload['timestamp']} (RFC 3161 TSA, {verified})")
            if payload["timestamp_authority"]:
                typer.echo(f"timestamp_authority: {payload['timestamp_authority']}")
        elif payload["timestamp"]:
            typer.echo(f"timestamp: {payload['timestamp']} (self-asserted)")
        if payload["process_chain"]:
            typer.echo(f"process_chain: {json.dumps(payload['process_chain'])}")
        if payload["error"]:
            typer.echo(f"error: {payload['error']}")

    exit_code = _exit_for_status(result.status)
    if exit_code:
        raise typer.Exit(code=exit_code)


@app.command("inspect")
def inspect(
    file: Annotated[Path, typer.Argument(help="DICOM or NIfTI file to inspect")],
    sidecar: Annotated[Path | None, typer.Option("--sidecar")] = None,
):
    if not file.exists():
        typer.echo(f"error: file not found: {file}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY)

    fmt = detect_format(file)
    try:
        if fmt == FileFormat.DICOM:
            ds = pydicom.dcmread(str(file), force=True)
            manifest = inspect_dataset(ds)
        elif fmt == FileFormat.NIFTI:
            manifest = inspect_file(file, sidecar=sidecar)
        else:
            raise typer.BadParameter(f"Unsupported file format: {file}")
    except Exception as exc:
        typer.echo(f"error: inspect failed: {exc}", err=True)
        logger.debug("inspect failure", exc_info=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    if manifest is None:
        typer.echo("No manifest found")
        raise typer.Exit(code=EXIT_CANNOT_VERIFY)
    typer.echo(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    app()
