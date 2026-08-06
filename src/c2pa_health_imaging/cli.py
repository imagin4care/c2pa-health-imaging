from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer

from c2pa_health_imaging.binding import VerificationResult, VerificationStatus
from c2pa_health_imaging.binding_profile import BindingProfile, BindingProfileError
from c2pa_health_imaging.crypto.keys import (
    generate_key_material,
    load_certificate,
    load_certificate_chain,
    load_private_key,
    save_certificate_chain,
    save_private_key,
)
from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings
from c2pa_health_imaging.dicom import signature as dicom_signature
from c2pa_health_imaging.formats import FileFormat, detect_format
from c2pa_health_imaging.nifti import signature as nifti_signature
from c2pa_health_imaging.process_chain import ProcessChain, parse_process_arg
from c2pa_health_imaging.process_validation import ProcessChainValidationError

app = typer.Typer(help="Health imaging provenance CLI")
logger = logging.getLogger("c2pa_health_imaging.cli")

EXIT_INVALID = 1
EXIT_CANNOT_VERIFY = 2
EXIT_UNTRUSTED = 3

_EXIT_FOR_STATUS = {
    VerificationStatus.VALID: 0,
    VerificationStatus.INVALID: EXIT_INVALID,
    VerificationStatus.UNTRUSTED: EXIT_UNTRUSTED,
    VerificationStatus.CANNOT_VERIFY: EXIT_CANNOT_VERIFY,
}


@dataclass(frozen=True)
class _FormatOps:
    """Sign/verify/inspect entry points for one supported imaging format."""

    sign: Callable[..., Path]
    verify: Callable[..., VerificationResult]
    inspect: Callable[..., dict | None]


_FORMAT_OPS: dict[FileFormat, _FormatOps] = {
    FileFormat.DICOM: _FormatOps(
        dicom_signature.sign_file, dicom_signature.verify_file, dicom_signature.inspect_file
    ),
    FileFormat.NIFTI: _FormatOps(
        nifti_signature.sign_file, nifti_signature.verify_file, nifti_signature.inspect_file
    ),
}


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(levelname)s: %(message)s")


def _result_to_dict(result: VerificationResult) -> dict:
    return {
        "status": result.status.value,
        "format": result.format,
        "binding_hash": result.binding_hash,
        "expected_binding_hash": result.expected_binding_hash,
        "signer_subject": result.signer_subject,
        "signer_fingerprint": result.signer_fingerprint,
        "process_chain": result.process_chain,
        "error": result.error,
    }


def _resolve_ops(file: Path) -> _FormatOps:
    """Validate the file exists and return the operations for its detected format."""
    if not file.exists():
        typer.echo(f"error: file not found: {file}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY)
    ops = _FORMAT_OPS.get(detect_format(file))
    if ops is None:
        typer.echo(f"error: unsupported file format: {file}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY)
    return ops


def _load_signing_material(cert_path: Path):
    try:
        chain = load_certificate_chain(cert_path)
    except ValueError:
        chain = [load_certificate(cert_path)]
    return chain[0], chain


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
    material = generate_key_material(subject)
    save_private_key(material.private_key, out_key, password=password)
    save_certificate_chain(material.certificate_chain, out_cert)
    typer.echo(f"Wrote key to {out_key}")
    typer.echo(f"Wrote certificate chain to {out_cert}")


@app.command("sign")
def sign(
    file: Annotated[Path, typer.Argument(help="DICOM or NIfTI file to sign")],
    key: Annotated[Path, typer.Option("--key", help="Private key PEM")],
    cert: Annotated[Path, typer.Option("--cert", help="Certificate PEM or chain PEM")],
    process: Annotated[
        list[str] | None,
        typer.Option(
            "--process",
            help=(
                "Process action: name=...;software=...;source_type=...;param.key=... "
                "(source_type marks AI involvement, e.g. trainedAlgorithmicMedia)"
            ),
        ),
    ] = None,
    out: Annotated[
        Path | None, typer.Option("--out", help="Detached .c2pa manifest output path")
    ] = None,
    binding_profile: Annotated[
        Path | None, typer.Option("--binding-profile", help="JSON binding profile")
    ] = None,
    binding_keyword: Annotated[
        list[str] | None,
        typer.Option("--binding-keyword", help="Additional DICOM binding keyword"),
    ] = None,
    key_password: Annotated[str | None, typer.Option("--key-password")] = None,
    tsa_url: Annotated[
        str | None, typer.Option("--tsa-url", help="RFC 3161 timestamp authority URL")
    ] = None,
):
    ops = _resolve_ops(file)

    try:
        private_key = load_private_key(key, password=key_password)
        certificate, cert_chain = _load_signing_material(cert)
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

    try:
        manifest_path = ops.sign(
            file,
            private_key,
            certificate,
            chain,
            profile,
            cert_chain=cert_chain,
            tsa_url=tsa_url,
            out_manifest=out,
        )
    except Exception as exc:
        typer.echo(f"error: failed to sign file: {exc}", err=True)
        logger.debug("sign failure", exc_info=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    typer.echo(f"Detached C2PA manifest written to {manifest_path}")


@app.command("verify")
def verify(
    file: Annotated[Path, typer.Argument(help="DICOM or NIfTI file to verify")],
    trust_cert: Annotated[
        list[Path] | None, typer.Option("--trust-cert", help="Trusted certificate or CA PEM")
    ] = None,
    trust_bundle: Annotated[
        Path | None, typer.Option("--trust-bundle", help="PEM bundle of trusted certificates")
    ] = None,
    allow_untrusted: Annotated[
        bool, typer.Option("--allow-untrusted", help="Skip trusted-signer enforcement")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
    manifest: Annotated[
        Path | None, typer.Option("--manifest", help="Detached .c2pa manifest path")
    ] = None,
):
    ops = _resolve_ops(file)

    try:
        trust_settings = build_c2pa_trust_settings(
            trust_cert=trust_cert,
            trust_bundle=trust_bundle,
            allow_untrusted=allow_untrusted,
        )
    except (FileNotFoundError, ValueError) as exc:
        typer.echo(f"error: invalid trust configuration: {exc}", err=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    try:
        result = ops.verify(file, manifest=manifest, trust_settings=trust_settings)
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
        if payload["process_chain"]:
            typer.echo(f"process_chain: {json.dumps(payload['process_chain'])}")
        if payload["error"]:
            typer.echo(f"error: {payload['error']}")

    exit_code = _EXIT_FOR_STATUS.get(result.status, EXIT_CANNOT_VERIFY)
    if exit_code:
        raise typer.Exit(code=exit_code)


@app.command("inspect")
def inspect(
    file: Annotated[Path, typer.Argument(help="DICOM or NIfTI file to inspect")],
    manifest: Annotated[
        Path | None, typer.Option("--manifest", help="Detached .c2pa manifest path")
    ] = None,
):
    ops = _resolve_ops(file)
    try:
        payload = ops.inspect(file, manifest=manifest)
    except Exception as exc:
        typer.echo(f"error: inspect failed: {exc}", err=True)
        logger.debug("inspect failure", exc_info=True)
        raise typer.Exit(code=EXIT_CANNOT_VERIFY) from exc

    if payload is None:
        typer.echo("No manifest found")
        raise typer.Exit(code=EXIT_CANNOT_VERIFY)
    typer.echo(json.dumps(payload, indent=2))


if __name__ == "__main__":
    app()
