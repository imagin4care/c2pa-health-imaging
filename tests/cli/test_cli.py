import json
import shutil
from pathlib import Path

import numpy as np
from typer.testing import CliRunner

from c2pa_health_imaging.c2pa_manifest import manifest_path
from c2pa_health_imaging.cli import app
from tests.conftest import FIXTURES_DIR
from tests.dicom.helpers import make_test_dataset, save_test_dataset
from tests.nifti.helpers import make_test_nifti

runner = CliRunner()


def _copy_signing_fixtures(tmp_path: Path) -> tuple[Path, Path, Path]:
    from c2pa_health_imaging.crypto.keys import load_certificate_chain, save_certificate_chain

    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    trust = tmp_path / "trust.pem"
    shutil.copy(FIXTURES_DIR / "es256_private.key", key)
    shutil.copy(FIXTURES_DIR / "es256_certs.pem", cert)
    chain = load_certificate_chain(cert)
    save_certificate_chain([chain[-1]], trust)
    return key, cert, trust


def test_cli_keygen_sign_verify_dicom(tmp_path: Path):
    key, cert, trust = _copy_signing_fixtures(tmp_path)
    dcm = tmp_path / "test.dcm"
    manifest = tmp_path / "test.c2pa"
    pixels = np.array([[10, 20], [30, 40]], dtype=np.uint16)
    save_test_dataset(make_test_dataset(pixels), str(dcm))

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
            str(manifest),
            "--process",
            "name=opened;software=CT",
        ],
    )
    assert sign_result.exit_code == 0, sign_result.stdout + str(sign_result.exception)

    verify_result = runner.invoke(
        app,
        ["verify", str(dcm), "--trust-cert", str(trust), "--manifest", str(manifest), "--json"],
    )
    assert verify_result.exit_code == 0, verify_result.stdout + str(verify_result.exception)
    payload = json.loads(verify_result.stdout)
    assert payload["status"] == "valid"
    assert payload["process_chain"][0]["name"] == "opened"


def test_cli_keygen_writes_files(tmp_path: Path):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    result = runner.invoke(app, ["keygen", "--out-key", str(key), "--out-cert", str(cert)])
    assert result.exit_code == 0
    assert key.exists()
    assert cert.exists()


def test_cli_sign_writes_default_manifest_path(tmp_path: Path):
    key, cert, _trust = _copy_signing_fixtures(tmp_path)
    dcm = tmp_path / "test.dcm"
    save_test_dataset(make_test_dataset(np.array([[1, 2]], dtype=np.uint16)), str(dcm))

    result = runner.invoke(app, ["sign", str(dcm), "--key", str(key), "--cert", str(cert)])
    assert result.exit_code == 0
    assert manifest_path(dcm).exists()


def test_cli_sign_verify_nifti(tmp_path: Path):
    key, cert, trust = _copy_signing_fixtures(tmp_path)
    nii = make_test_nifti(tmp_path / "vol.nii")

    assert runner.invoke(
        app, ["sign", str(nii), "--key", str(key), "--cert", str(cert)]
    ).exit_code == 0
    assert runner.invoke(
        app, ["verify", str(nii), "--trust-cert", str(trust), "--json"]
    ).exit_code == 0


def test_cli_verify_distinct_exit_codes(tmp_path: Path):
    key, cert, trust = _copy_signing_fixtures(tmp_path)
    nii = make_test_nifti(tmp_path / "unsigned.nii")

    cannot_verify = runner.invoke(app, ["verify", str(nii), "--json"])
    assert cannot_verify.exit_code == 2

    runner.invoke(app, ["sign", str(nii), "--key", str(key), "--cert", str(cert)])

    untrusted = runner.invoke(app, ["verify", str(nii), "--json"])
    assert untrusted.exit_code == 3

    valid = runner.invoke(app, ["verify", str(nii), "--trust-cert", str(trust), "--json"])
    assert valid.exit_code == 0
