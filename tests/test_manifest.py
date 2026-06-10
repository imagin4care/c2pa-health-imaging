from c2pa_health_imaging.manifest import SPEC_VERSION, build_manifest
from c2pa_health_imaging.process_chain import ProcessAction, ProcessChain


def test_manifest_canonical_bytes_are_stable():
    chain = ProcessChain(
        actions=[ProcessAction(name="acquire", software="Scanner", timestamp="2026-01-01T00:00:00Z")]
    )
    manifest = build_manifest(
        file_format="dicom",
        binding_hash="abc123",
        process_chain=chain,
        signer_subject="Test Signer",
        timestamp="2026-01-01T00:00:00Z",
    )

    first = manifest.canonical_bytes()
    second = manifest.canonical_bytes()
    assert first == second
    assert b'"binding_hash":"abc123"' in first


def test_manifest_round_trip_json():
    chain = ProcessChain(actions=[ProcessAction(name="export")])
    manifest = build_manifest(
        file_format="nifti",
        binding_hash="deadbeef",
        process_chain=chain,
        signer_subject="Signer",
        timestamp="2026-01-01T00:00:00Z",
    )
    restored = manifest.from_dict(manifest.to_dict())
    assert restored.format == "nifti"
    assert restored.binding_hash == "deadbeef"
    assert restored.spec_version == SPEC_VERSION


def test_manifest_omits_binding_keywords_when_unset():
    chain = ProcessChain(actions=[ProcessAction(name="export")])
    manifest = build_manifest(
        file_format="dicom",
        binding_hash="abc123",
        process_chain=chain,
        signer_subject="Signer",
        timestamp="2026-01-01T00:00:00Z",
    )

    assert "binding_keywords" not in manifest.to_dict()


def test_manifest_round_trip_binding_keywords():
    chain = ProcessChain(actions=[ProcessAction(name="export")])
    manifest = build_manifest(
        file_format="dicom",
        binding_hash="abc123",
        process_chain=chain,
        signer_subject="Signer",
        timestamp="2026-01-01T00:00:00Z",
        binding_keywords=["Rows", "Columns", "PixelSpacing"],
    )
    restored = manifest.from_dict(manifest.to_dict())

    assert restored.binding_keywords == ["Rows", "Columns", "PixelSpacing"]
