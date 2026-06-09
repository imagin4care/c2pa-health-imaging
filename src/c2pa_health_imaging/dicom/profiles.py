from __future__ import annotations

from hashlib import sha256

import pydicom

from c2pa_health_imaging.dicom.metadata import QUANTITATIVE_KEYWORDS, canonical_metadata_json
from c2pa_health_imaging.dicom.pixels import canonical_pixel_bytes


def quantitative_profile_hash(ds: pydicom.Dataset) -> str:
    """
    Hash the quantitative meaning of the image.

    Includes:
    - canonical decoded stored pixels
    - quantitative metadata that changes how pixel values are interpreted
    """
    pixel_bytes = canonical_pixel_bytes(ds)
    metadata_json = canonical_metadata_json(ds, QUANTITATIVE_KEYWORDS)

    hasher = sha256()
    hasher.update(b"profile:quantitative:v1\n")
    hasher.update(b"pixels:\n")
    hasher.update(pixel_bytes)
    hasher.update(b"\nmetadata:\n")
    hasher.update(metadata_json.encode("utf-8"))

    return hasher.hexdigest()
