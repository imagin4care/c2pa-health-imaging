from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from typing import Any

import numpy as np


class CannotDecode(Exception):
    """Raised when pixel/voxel data cannot be decoded."""


class VerificationStatus(str, Enum):
    VALID = "valid"
    INVALID = "invalid"
    UNTRUSTED = "untrusted"
    CANNOT_VERIFY = "cannot_verify"


@dataclass(frozen=True)
class VerificationResult:
    status: VerificationStatus
    binding_hash: str | None = None
    expected_binding_hash: str | None = None
    signer_subject: str | None = None
    signer_fingerprint: str | None = None
    process_chain: list[dict[str, Any]] | None = None
    error: str | None = None
    format: str | None = None
    timestamp: str | None = None
    timestamp_kind: str | None = None
    timestamp_authority: str | None = None
    timestamp_verified: bool | None = None


def canonical_pixel_array(pixels: np.ndarray) -> np.ndarray:
    """Normalize a decoded pixel/voxel array to a canonical form."""
    arr = np.asarray(pixels)
    little_endian_dtype = arr.dtype.newbyteorder("<")
    arr = arr.astype(little_endian_dtype, copy=False)
    return np.ascontiguousarray(arr)


def canonical_metadata_json(metadata: dict[str, Any]) -> str:
    return json.dumps(metadata, sort_keys=True, separators=(",", ":"))


def binding_hash(pixels: np.ndarray, metadata: dict[str, Any]) -> str:
    """
    Compute a deterministic binding hash over decoded pixels and metadata.

    Canonical form:
    - decoded pixel array, little-endian dtype, C-contiguous
    - canonical JSON metadata (interpretation + geometry)
    """
    arr = canonical_pixel_array(pixels)
    hasher = sha256()
    hasher.update(b"binding:v1\n")
    hasher.update(b"shape:")
    hasher.update(repr(tuple(arr.shape)).encode("utf-8"))
    hasher.update(b"\ndtype:")
    hasher.update(arr.dtype.str.encode("utf-8"))
    hasher.update(b"\npixels:\n")
    hasher.update(arr.tobytes(order="C"))
    hasher.update(b"\nmetadata:\n")
    hasher.update(canonical_metadata_json(metadata).encode("utf-8"))
    return hasher.hexdigest()
