"""Least-significant-bit watermarking for integer pixel arrays.

The payload is embedded in the LSB plane of the flattened pixel array behind a
magic marker and length prefix. The perturbation is at most one gray level per
voxel, far below diagnostic noise floors, and survives any processing that
preserves pixel values exactly (PACS routing, file re-saves, format re-wraps).

The watermark must be embedded *before* signing so the signed binding hash
covers the watermarked pixels.
"""

from __future__ import annotations

from itertools import permutations, product

import numpy as np

_MAGIC = b"C2PW"
_HEADER_BYTES = len(_MAGIC) + 4  # magic + big-endian payload length


class WatermarkCapacityError(ValueError):
    """Raised when the pixel array is too small to carry the payload."""


def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits).tobytes()


def embed_payload(pixels: np.ndarray, payload: bytes) -> np.ndarray:
    """Return a copy of ``pixels`` with ``payload`` embedded in the LSB plane."""
    if not np.issubdtype(pixels.dtype, np.integer):
        raise TypeError("LSB watermarking requires an integer pixel array")
    message = _MAGIC + len(payload).to_bytes(4, "big") + payload
    bits = _bytes_to_bits(message)
    flat = pixels.reshape(-1)
    if bits.size > flat.size:
        raise WatermarkCapacityError(
            f"Payload needs {bits.size} pixels; array has {flat.size}"
        )
    watermarked = pixels.copy().reshape(-1)
    lsb_mask = ~np.array(1, dtype=pixels.dtype)
    watermarked[: bits.size] = (watermarked[: bits.size] & lsb_mask) | bits.astype(pixels.dtype)
    return watermarked.reshape(pixels.shape)


def extract_payload(pixels: np.ndarray) -> bytes | None:
    """Extract an embedded payload, or return None when no watermark is present."""
    if not np.issubdtype(pixels.dtype, np.integer):
        return None
    flat = pixels.reshape(-1)
    header_bits = _HEADER_BYTES * 8
    if flat.size < header_bits:
        return None
    header = _bits_to_bytes((flat[:header_bits] & 1).astype(np.uint8))
    if header[: len(_MAGIC)] != _MAGIC:
        return None
    length = int.from_bytes(header[len(_MAGIC) :], "big")
    total_bits = (_HEADER_BYTES + length) * 8
    if length < 0 or total_bits > flat.size:
        return None
    message = _bits_to_bytes((flat[:total_bits] & 1).astype(np.uint8))
    return message[_HEADER_BYTES:]


def extract_payload_any_orientation(pixels: np.ndarray) -> bytes | None:
    """Extract a payload from an array whose axes may have been permuted or flipped.

    Lossless reorientation (e.g. a NIfTI RAS canonicalization: axis transposes and
    flips) preserves voxel values but scrambles the flattening order the LSB
    watermark relies on. Trying every axis permutation and flip combination
    (48 candidates for 3-D) undoes any such reorientation. Interpolating
    resampling still destroys the watermark — this only recovers value-preserving
    transforms.
    """
    if not np.issubdtype(pixels.dtype, np.integer):
        return None
    for perm in permutations(range(pixels.ndim)):
        transposed = np.transpose(pixels, perm)
        for flips in product((False, True), repeat=pixels.ndim):
            candidate = transposed[
                tuple(slice(None, None, -1) if flip else slice(None) for flip in flips)
            ]
            payload = extract_payload(candidate)
            if payload is not None:
                return payload
    return None
