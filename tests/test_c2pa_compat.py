"""C2PA interoperability tests against the official C2PA engine.

These tests cross-check this project's output against the *official* C2PA
implementation via the ``c2pa`` Python binding (the same Rust core that powers
``c2patool``). They serve two purposes:

1. Lock in the boundary the README documents: this project emits a **custom**
   provenance manifest (JSON sidecar / DICOM private block) and is **not**
   interoperable C2PA (no JUMBF/COSE manifest store). If a future change ever
   started producing real C2PA-readable output, these assertions would flip and
   force us to revisit the docs and the claims we make to users.
2. Record the one place we *do* overlap with C2PA: the signing primitive.
   Signing uses ECDSA P-256 / SHA-256, which is exactly C2PA's ``es256``
   algorithm.

The official binding (``c2pa-python``) ships as a prebuilt wheel with a native
extension; if it cannot be imported in a given environment the whole module is
skipped rather than failing the suite.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

c2pa = pytest.importorskip("c2pa", reason="official c2pa-python binding not installed")

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from c2pa_health_imaging.crypto.keys import generate_keypair  # noqa: E402
from c2pa_health_imaging.dicom.signature import inspect_dataset, sign_dataset  # noqa: E402
from c2pa_health_imaging.nifti.signature import read_sidecar, sign_file  # noqa: E402
from tests.dicom.helpers import make_test_dataset  # noqa: E402
from tests.nifti.helpers import make_test_nifti  # noqa: E402

# Media type the project actually writes its NIfTI sidecar as (plain JSON), and
# the binary C2PA manifest-store type a real ``.c2pa`` sidecar would use.
JSON_MEDIA_TYPE = "application/json"
C2PA_MANIFEST_STORE_TYPE = "application/c2pa"


def _read(format_or_path, data: bytes):
    return c2pa.Reader(format_or_path, io.BytesIO(data))


def test_official_c2pa_engine_is_live():
    """Positive control: the official reader works and discriminates by content.

    A clean PNG is a *supported* C2PA container, so the reader must get far
    enough to report that there is simply no manifest embedded (no JUMBF data).
    This proves the negative assertions below are genuine format gaps, not a
    dead or mis-wired engine.
    """
    supported = c2pa.Reader.get_supported_mime_types()
    assert "image/png" in supported
    assert "image/jpeg" in supported

    clean_png = _tiny_png()
    with pytest.raises(c2pa.C2paError.ManifestNotFound):
        _read("image/png", clean_png)


def test_health_imaging_formats_unsupported_by_c2pa():
    """DICOM and NIfTI are not container formats the C2PA toolchain can read.

    ``c2patool`` / the C2PA SDK have no reader for either format, so there is no
    in-asset embedding path for these health-imaging files at all. This is the
    root reason the project falls back to a sidecar / private-block design.
    """
    supported = {mime.lower() for mime in c2pa.Reader.get_supported_mime_types()}
    assert not any("dicom" in mime for mime in supported)
    assert not any("nifti" in mime for mime in supported)


def test_nifti_sidecar_is_not_a_c2pa_manifest_store(tmp_path: Path):
    """The ``.c2pa.json`` sidecar is custom JSON, not a binary C2PA sidecar."""
    nii = make_test_nifti(tmp_path / "scan.nii")
    private_key, cert = generate_keypair("Compat Signer")
    sidecar = sign_file(nii, private_key, cert)

    # Sanity: it is our own schema, not a C2PA manifest store.
    payload = read_sidecar(sidecar)
    assert set(payload) == {"manifest", "signature", "certificate"}
    assert payload["manifest"]["spec_version"]  # project spec, not c2pa

    raw = sidecar.read_bytes()
    # A real .c2pa sidecar is a binary JUMBF box, never a JSON document.
    assert raw.lstrip()[:1] == b"{"
    assert b"jumb" not in raw

    # The media type the sidecar is actually served/stored as is unreadable.
    with pytest.raises(c2pa.C2paError.NotSupported):
        _read(JSON_MEDIA_TYPE, raw)

    # Even if a caller mislabels it as a C2PA manifest store, parsing fails:
    # there is no JUMBF header.
    with pytest.raises(c2pa.C2paError):
        _read(C2PA_MANIFEST_STORE_TYPE, raw)


def test_dicom_embedded_manifest_is_not_c2pa(tmp_path: Path):
    """The DICOM manifest lives in a private block, not a C2PA JUMBF box."""
    import numpy as np

    ds = make_test_dataset(np.arange(16, dtype="<u2").reshape(4, 4))
    private_key, cert = generate_keypair("Compat Signer")
    sign_dataset(ds, private_key, cert)

    # Our manifest is recoverable through our own inspector with our schema.
    manifest = inspect_dataset(ds)
    assert manifest is not None
    assert "binding_hash" in manifest and "spec_version" in manifest

    out = tmp_path / "signed.dcm"
    ds.save_as(str(out), enforce_file_format=True)
    raw = out.read_bytes()
    # No C2PA manifest store / JUMBF box is embedded in the DICOM bytes.
    assert b"jumb" not in raw
    assert b"c2pa" not in raw.lower() or b"C2PA Health Imaging" in raw  # only our private creator

    supported = {mime.lower() for mime in c2pa.Reader.get_supported_mime_types()}
    assert not any("dicom" in mime for mime in supported)


def test_signing_primitive_matches_c2pa_es256():
    """The signing key/alg overlap with C2PA even though the container does not.

    Signing is ECDSA over the P-256 (SECP256R1) curve with SHA-256, which is the
    exact primitive behind C2PA's ``es256`` signing algorithm. This is the only
    component that could be reused as-is in a future interoperable build.
    """
    assert hasattr(c2pa.C2paSigningAlg, "ES256")

    _, cert = generate_keypair("Compat Signer")
    public_key = cert.public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert isinstance(public_key.curve, ec.SECP256R1)


def _tiny_png() -> bytes:
    """Smallest valid PNG (1x1 RGB), built without an image library."""
    import struct
    import zlib

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return signature + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
