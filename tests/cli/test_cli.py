import json
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives import serialization
from typer.testing import CliRunner

import c2pa_health_imaging.cli as cli
from c2pa_health_imaging.cli import app
from c2pa_health_imaging.crypto.keys import generate_keypair
from tests.dicom.helpers import make_test_dataset, save_test_dataset
from tests.nifti.helpers import make_test_nifti
from tests.timestamp_helpers import local_timestamper

runner = CliRunner()


def test_cli_keygen_sign_verify_dicom(tmp_path: Path):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    dcm = tmp_path / "test.dcm"
    signed = tmp_path / "signed.dcm"
    pixels = np.array([[10, 20], [30, 40]], dtype=np.uint16)
    save_test_dataset(make_test_dataset(pixels), str(dcm))

    assert runner.invoke(app, ["keygen", "--out-key", str(key), "--out-cert", str(cert)]).exit_code == 0
    sign_result = runner.invoke(
        app,
        [
            "sign",
            str(dcm),
            "--key",
            str(key),
            "--cert",
            str(cert),
            "--out",
            str(signed),
            "--process",
            "name=acquire;software=CT",
        ],
    )
    assert sign_result.exit_code == 0

    verify_result = runner.invoke(
        app,
        ["verify", str(signed), "--trust-cert", str(cert), "--json"],
    )
    assert verify_result.exit_code == 0, verify_result.stdout + str(verify_result.exception)
    payload = json.loads(verify_result.stdout)
    assert payload["status"] == "valid"
    assert payload["process_chain"][0]["name"] == "acquire"


def test_cli_sign_requires_out_or_in_place(tmp_path: Path):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    dcm = tmp_path / "test.dcm"
    save_test_dataset(make_test_dataset(np.array([[1, 2]], dtype=np.uint16)), str(dcm))
    runner.invoke(app, ["keygen", "--out-key", str(key), "--out-cert", str(cert)])

    result = runner.invoke(app, ["sign", str(dcm), "--key", str(key), "--cert", str(cert)])
    assert result.exit_code == 2


def test_cli_sign_verify_nifti(tmp_path: Path):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    nii = make_test_nifti(tmp_path / "vol.nii")

    runner.invoke(app, ["keygen", "--out-key", str(key), "--out-cert", str(cert)])
    assert runner.invoke(
        app, ["sign", str(nii), "--key", str(key), "--cert", str(cert)]
    ).exit_code == 0
    assert runner.invoke(
        app, ["verify", str(nii), "--trust-cert", str(cert), "--json"]
    ).exit_code == 0


def test_cli_sign_verify_with_rfc3161_tsa(tmp_path: Path, monkeypatch):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    tsa_cert_path = tmp_path / "tsa.pem"
    nii = make_test_nifti(tmp_path / "vol.nii")

    tsa_key, tsa_cert = generate_keypair("CLI TSA")
    tsa_cert_path.write_bytes(tsa_cert.public_bytes(serialization.Encoding.PEM))

    # Avoid real network: route --tsa-url to an in-process issuer.
    monkeypatch.setattr(
        cli, "make_http_timestamper", lambda *a, **k: local_timestamper(tsa_key, tsa_cert)
    )

    runner.invoke(app, ["keygen", "--out-key", str(key), "--out-cert", str(cert)])
    sign = runner.invoke(
        app,
        ["sign", str(nii), "--key", str(key), "--cert", str(cert), "--tsa-url", "https://tsa.example"],
    )
    assert sign.exit_code == 0, sign.stdout + str(sign.exception)

    verify = runner.invoke(
        app,
        ["verify", str(nii), "--trust-cert", str(cert), "--tsa-cert", str(tsa_cert_path), "--json"],
    )
    assert verify.exit_code == 0, verify.stdout + str(verify.exception)
    payload = json.loads(verify.stdout)
    assert payload["status"] == "valid"
    assert payload["timestamp_kind"] == "rfc3161"
    assert payload["timestamp_verified"] is True
    assert "CLI TSA" in payload["timestamp_authority"]


def test_cli_verify_distinct_exit_codes(tmp_path: Path):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    nii = make_test_nifti(tmp_path / "unsigned.nii")

    cannot_verify = runner.invoke(app, ["verify", str(nii), "--json"])
    assert cannot_verify.exit_code == 2

    runner.invoke(app, ["keygen", "--out-key", str(key), "--out-cert", str(cert)])
    runner.invoke(app, ["sign", str(nii), "--key", str(key), "--cert", str(cert)])

    untrusted = runner.invoke(app, ["verify", str(nii), "--json"])
    assert untrusted.exit_code == 3

    valid = runner.invoke(app, ["verify", str(nii), "--trust-cert", str(cert), "--json"])
    assert valid.exit_code == 0
