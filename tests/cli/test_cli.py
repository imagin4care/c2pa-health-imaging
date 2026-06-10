import json
from pathlib import Path

import numpy as np
from typer.testing import CliRunner

from c2pa_health_imaging.cli import app
from tests.dicom.helpers import make_test_dataset, save_test_dataset
from tests.nifti.helpers import make_test_nifti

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
