from __future__ import annotations

from decimal import Decimal, InvalidOperation
from typing import Any

import numpy as np
import pydicom
from pydicom.multival import MultiValue
from pydicom.sequence import Sequence

from c2pa_health_imaging.binding import CannotDecode, canonical_pixel_array
from c2pa_health_imaging.binding_profile import BindingProfile


def _normalize_number(value: Any) -> str:
    try:
        decimal_value = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return str(value)
    return format(decimal_value.normalize(), "f")


def normalize_value(value: Any) -> Any:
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
        return [normalize_value(item) for item in value]
    if isinstance(value, Sequence):
        return [normalize_dicom_dataset(item) for item in value]
    if isinstance(value, pydicom.Dataset):
        return normalize_dicom_dataset(value)
    return str(value).strip()


def normalize_dicom_dataset(ds: pydicom.Dataset) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for element in ds:
        key = element.keyword or str(element.tag)
        normalized[key] = normalize_value(element.value)
    return dict(sorted(normalized.items()))


def extract_metadata(
    ds: pydicom.Dataset,
    profile: BindingProfile | None = None,
) -> dict[str, Any]:
    binding_profile = profile or BindingProfile()
    data: dict[str, Any] = {}
    for keyword in binding_profile.resolved_keywords():
        value = getattr(ds, keyword, None)
        data[keyword] = normalize_value(value)
    return data


def decode_pixels(ds: pydicom.Dataset) -> np.ndarray:
    try:
        arr = ds.pixel_array
    except Exception as exc:
        raise CannotDecode(str(exc)) from exc
    return canonical_pixel_array(arr)


def extract_binding_data(
    ds: pydicom.Dataset,
    profile: BindingProfile | None = None,
) -> tuple[np.ndarray, dict[str, Any]]:
    pixels = decode_pixels(ds)
    metadata = extract_metadata(ds, profile=profile)
    return pixels, metadata
