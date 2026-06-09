from __future__ import annotations

from hashlib import sha256

import numpy as np
import pydicom


class CannotDecodePixelData(Exception):
    """Raised when DICOM pixel data cannot be decoded."""

    def __init__(self, message: str = None):
        specific_message = (
            "Failed to decode DICOM pixel data. " +
            (f"Details: {message}" if message else "No additional details provided.")
        )
        super().__init__(specific_message)



def _decode_canonical_pixel_array(ds: pydicom.Dataset) -> np.ndarray:
    try:
        arr = ds.pixel_array
    except Exception as exc:
        raise CannotDecodePixelData(str(exc)) from exc

    arr = np.asarray(arr)
    little_endian_dtype = arr.dtype.newbyteorder("<")
    arr = arr.astype(little_endian_dtype, copy=False)
    return np.ascontiguousarray(arr)


def canonical_pixel_bytes(ds: pydicom.Dataset) -> bytes:
    """
    Decode DICOM pixels and serialize them in a stable canonical form.

    Canonical form:
    - decoded pixel array
    - little-endian dtype
    - C-contiguous memory order
    - all frames preserved in array order
    """
    arr = _decode_canonical_pixel_array(ds)
    return arr.tobytes(order="C")


def stored_pixel_hash(ds: pydicom.Dataset) -> str:
    """Return SHA-256 hash of the canonical decoded pixel array, shape, and dtype."""
    arr = _decode_canonical_pixel_array(ds)

    hasher = sha256()
    hasher.update(b"profile:stored-pixel:v1\n")
    hasher.update(b"shape:")
    hasher.update(repr(tuple(arr.shape)).encode("utf-8"))
    hasher.update(b"\ndtype:")
    hasher.update(arr.dtype.str.encode("utf-8"))
    hasher.update(b"\npixels:\n")
    hasher.update(arr.tobytes(order="C"))

    return hasher.hexdigest()
