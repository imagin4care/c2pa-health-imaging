from __future__ import annotations

from pathlib import Path

from c2pa_health_imaging.formats import FileFormat

MANIFEST_STORE_MIME = "application/c2pa"
DEFAULT_TSA_URL = "http://timestamp.digicert.com"

_ASSET_MIME: dict[FileFormat, str] = {
    FileFormat.DICOM: "application/dicom",
    FileFormat.NIFTI: "application/nifti",
}


def manifest_path(asset_path: str | Path) -> Path:
    """Return the default detached C2PA manifest path for an asset."""
    return Path(str(asset_path) + ".c2pa")


def c2pa_asset_mime(fmt: FileFormat) -> str:
    """MIME type used when signing/verifying an asset as a detached C2PA sidecar."""
    try:
        return _ASSET_MIME[fmt]
    except KeyError:
        raise ValueError(f"Unsupported format for C2PA asset binding: {fmt}") from None


def c2pa_ingredient_mime(fmt: FileFormat) -> str:
    """Alias for :func:`c2pa_asset_mime` (historical name)."""
    return c2pa_asset_mime(fmt)
