"""C2PA Health Imaging Semantic Binding Profile hashes for DICOM datasets.

Each semantic binding profile defines a deterministic hash over pixel data and
selected metadata for technical equivalence checking. These are not DICOM SOP
Class or application profiles, and not C2PA manifest profiles.
"""

from __future__ import annotations

from hashlib import sha256

import pydicom

from c2pa_health_imaging.dicom.metadata import (
    GEOMETRY_KEYWORDS,
    QUANTITATIVE_KEYWORDS,
    canonical_metadata_json,
)
from c2pa_health_imaging.dicom.pixels import canonical_pixel_bytes


def _profile_hash(profile_name: str, pixel_bytes: bytes, metadata_json: str) -> str:
    hasher = sha256()
    hasher.update(f"profile:{profile_name}:v1\n".encode("utf-8"))
    hasher.update(b"pixels:\n")
    hasher.update(pixel_bytes)
    hasher.update(b"\nmetadata:\n")
    hasher.update(metadata_json.encode("utf-8"))
    return hasher.hexdigest()


def quantitative_profile_hash(ds: pydicom.Dataset) -> str:
    """
    Hash for the quantitative semantic binding profile.

    Includes:
    - canonical decoded stored pixels
    - metadata that changes how pixel values are interpreted
    """
    return _profile_hash(
        profile_name="quantitative",
        pixel_bytes=canonical_pixel_bytes(ds),
        metadata_json=canonical_metadata_json(ds, QUANTITATIVE_KEYWORDS),
    )


def geometry_profile_hash(ds: pydicom.Dataset) -> str:
    """
    Hash for the geometry semantic binding profile.

    Includes:
    - canonical decoded stored pixels
    - metadata that defines pixel spacing, orientation, position, and frame order
    """
    return _profile_hash(
        profile_name="geometry",
        pixel_bytes=canonical_pixel_bytes(ds),
        metadata_json=canonical_metadata_json(ds, GEOMETRY_KEYWORDS),
    )
