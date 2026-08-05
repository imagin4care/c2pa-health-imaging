import io
import json
from pathlib import Path

import numpy as np
from c2pa import Reader

from c2pa_health_imaging.binding import VerificationStatus
from c2pa_health_imaging.c2pa_manifest import (
    MANIFEST_STORE_MIME,
    c2pa_asset_mime,
    manifest_path,
    read_manifest_store,
)
from c2pa_health_imaging.c2pa_manifest.reader import _claim_signature_valid
from c2pa_health_imaging.crypto.keys import KeyMaterial
from c2pa_health_imaging.crypto.trust import build_c2pa_trust_settings
from c2pa_health_imaging.dicom.signature import inspect_file, sign_file, verify_file
from c2pa_health_imaging.formats import FileFormat
from c2pa_health_imaging.process_chain import (
    DIGITAL_SOURCE_TYPE_PREFIX,
    ProcessAction,
    ProcessChain,
)
from tests.dicom.helpers import make_test_dataset, save_test_dataset


def test_c2pa_manifest_round_trip(
    tmp_path: Path,
    c2pa_signer_material: KeyMaterial,
    c2pa_trust_bundle: Path,
):
    dcm = tmp_path / "sample.dcm"
    save_test_dataset(make_test_dataset(np.array([[5, 6]], dtype=np.uint16)), str(dcm))

    sign_file(
        dcm,
        c2pa_signer_material.private_key,
        c2pa_signer_material.certificate,
        cert_chain=c2pa_signer_material.certificate_chain,
    )
    manifest = manifest_path(dcm)
    assert manifest.exists()
    assert manifest.suffix == ".c2pa"

    trust = build_c2pa_trust_settings(trust_cert=[c2pa_trust_bundle])
    validation = read_manifest_store(
        manifest,
        trust_settings=trust,
        asset_path=dcm,
        asset_mime=c2pa_asset_mime(FileFormat.DICOM),
    )
    assert validation.health_manifest is not None
    assert validation.health_manifest.format == "dicom"
    assert validation.claim_signature_valid is True

    result = verify_file(dcm, trust_settings=trust)
    assert result.status == VerificationStatus.VALID


def test_ai_source_type_marked_in_manifest(
    tmp_path: Path,
    c2pa_signer_material: KeyMaterial,
):
    dcm = tmp_path / "synthetic.dcm"
    save_test_dataset(make_test_dataset(np.array([[7, 8]], dtype=np.uint16)), str(dcm))
    ai_uri = DIGITAL_SOURCE_TYPE_PREFIX + "trainedAlgorithmicMedia"
    chain = ProcessChain(
        actions=[
            ProcessAction(
                name="created",
                software="pseudo-CT generator",
                source_type="trainedAlgorithmicMedia",
            )
        ]
    )

    manifest = sign_file(
        dcm,
        c2pa_signer_material.private_key,
        c2pa_signer_material.certificate,
        chain,
        cert_chain=c2pa_signer_material.certificate_chain,
    )

    # Standard c2pa.actions assertion carries digitalSourceType for generic validators.
    with Reader(MANIFEST_STORE_MIME, io.BytesIO(manifest.read_bytes())) as reader:
        store = json.loads(reader.json())
    active = store["manifests"][store["active_manifest"]]
    actions_assertion = next(
        a["data"] for a in active["assertions"] if a["label"].startswith("c2pa.actions")
    )
    assert any(a.get("digitalSourceType") == ai_uri for a in actions_assertion["actions"])

    # Health-binding assertion preserves the same classification.
    payload = inspect_file(dcm)
    assert payload is not None
    assert payload["process_chain"][0]["source_type"] == ai_uri


def test_claim_validation_rejects_tampered_assertions():
    results = {
        "activeManifest": {
            "success": [{"code": "claimSignature.validated"}],
            "failure": [{"code": "assertion.hashedURI.mismatch"}],
        }
    }
    assert _claim_signature_valid(results) is False
    # dataHash.mismatch is ignored for the claim-signature flag (content integrity
    # is reported separately via asset_hard_binding_valid).
    results["activeManifest"]["failure"] = [{"code": "assertion.dataHash.mismatch"}]
    assert (
        _claim_signature_valid(
            results,
            ignore_codes=frozenset({"assertion.dataHash.mismatch"}),
        )
        is True
    )
    assert _claim_signature_valid(results) is False
