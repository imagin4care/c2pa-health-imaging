from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import nibabel as nib
import numpy as np

from c2pa_health_imaging.binding import canonical_pixel_array
from c2pa_health_imaging.c2pa_manifest import manifest_path


def sidecar_path(file_path: str | Path) -> Path:
    """Return the default detached C2PA manifest path for a NIfTI file."""
    return manifest_path(file_path)


def _normalize_affine(affine: np.ndarray) -> list[list[str]]:
    return [[format(float(v), ".8g") for v in row] for row in affine.tolist()]


def extract_metadata(img: nib.Nifti1Image) -> dict[str, Any]:
    header = img.header
    return {
        "dim": [int(v) for v in header["dim"][1 : int(header["dim"][0]) + 1]],
        "pixdim": [format(float(v), ".8g") for v in header["pixdim"][1:4]],
        "datatype": int(header["datatype"]),
        "scl_slope": format(float(header["scl_slope"]), ".8g"),
        "scl_inter": format(float(header["scl_inter"]), ".8g"),
        "xyzt_units": int(header["xyzt_units"]),
        "affine": _normalize_affine(img.affine),
    }


def decode_voxels(img: nib.Nifti1Image) -> np.ndarray:
    data = img.get_fdata(dtype=np.float64)
    return canonical_pixel_array(data)


def extract_binding_data(file_path: str | Path) -> tuple[np.ndarray, dict[str, Any]]:
    img = cast(nib.Nifti1Image, nib.load(str(file_path)))
    return decode_voxels(img), extract_metadata(img)
