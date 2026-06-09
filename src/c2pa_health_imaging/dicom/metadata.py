from __future__ import annotations

import json
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from typing import Any

import pydicom
from pydicom.multival import MultiValue
from pydicom.sequence import Sequence


QUANTITATIVE_KEYWORDS = [
    "BitsAllocated",
    "BitsStored",
    "HighBit",
    "PixelRepresentation",
    "RescaleSlope",
    "RescaleIntercept",
    "RescaleType",
    "ModalityLUTSequence",
    "RealWorldValueMappingSequence",
]

GEOMETRY_KEYWORDS = [
    "Rows",
    "Columns",
    "PixelSpacing",
    "ImagerPixelSpacing",
    "ImageOrientationPatient",
    "ImagePositionPatient",
    "SliceThickness",
    "SpacingBetweenSlices",
    "FrameOfReferenceUID",
    "NumberOfFrames",
    "SharedFunctionalGroupsSequence",
    "PerFrameFunctionalGroupsSequence",
]


def _normalize_number(value: Any) -> str:
    try:
        decimal_value = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return str(value)

    return format(decimal_value.normalize(), "f")


def normalize_dicom_value(value: Any) -> Any:
    """
    Convert DICOM values into stable JSON-compatible values.

    This makes values like 1 and 1.0 canonicalize the same way.
    """
    if value is None:
        return None

    if isinstance(value, bytes):
        return value.hex()

    if isinstance(value, str):
        return value.strip()

    if isinstance(value, bool):
        return value

    if isinstance(value, int | float):
        return _normalize_number(value)

    if isinstance(value, Decimal):
        return _normalize_number(value)

    if isinstance(value, MultiValue | list | tuple):
        return [normalize_dicom_value(item) for item in value]

    if isinstance(value, Sequence):
        return [normalize_dicom_dataset(item) for item in value]

    if isinstance(value, pydicom.Dataset):
        return normalize_dicom_dataset(value)

    return str(value).strip()


def normalize_dicom_dataset(ds: pydicom.Dataset) -> dict[str, Any]:
    normalized: dict[str, Any] = {}

    for element in ds:
        key = element.keyword or str(element.tag)
        normalized[key] = normalize_dicom_value(element.value)

    return dict(sorted(normalized.items()))


def canonical_metadata_json(ds: pydicom.Dataset, keywords: list[str]) -> str:
    data = {}

    for keyword in keywords:
        value = getattr(ds, keyword, None)
        data[keyword] = normalize_dicom_value(value)

    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def metadata_hash(ds: pydicom.Dataset, keywords: list[str]) -> str:
    canonical = canonical_metadata_json(ds, keywords)
    return sha256(canonical.encode("utf-8")).hexdigest()
