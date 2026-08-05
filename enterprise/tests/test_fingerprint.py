from __future__ import annotations

import numpy as np
import pytest
from scipy import ndimage

from c2pa_health_enterprise.fingerprint import (
    FingerprintError,
    compute_fingerprint,
)

WEAK_BITS = 12


# --- distortion helpers (in-plane, applied per slice) -----------------------


def _per_slice(volume: np.ndarray, fn) -> np.ndarray:
    return np.stack([np.clip(fn(s.astype(np.float64)), 0, None) for s in volume]).astype(
        np.int16
    )


def _resample(volume: np.ndarray, factor) -> np.ndarray:
    return _per_slice(volume, lambda s: ndimage.zoom(s, factor, order=1))


def _rotate_translate(volume: np.ndarray) -> np.ndarray:
    def fn(s):
        rotated = ndimage.rotate(s, 12.0, reshape=False, order=1)
        return ndimage.shift(rotated, (10.0, 6.0), order=1)

    return _per_slice(volume, fn)


def _shear(volume: np.ndarray) -> np.ndarray:
    matrix = np.array([[1.0, 0.25], [0.0, 1.0]])
    return _per_slice(volume, lambda s: ndimage.affine_transform(s, matrix, order=1))


def _stretch(volume: np.ndarray) -> np.ndarray:
    return _per_slice(volume, lambda s: ndimage.zoom(s, (1.0, 1.3), order=1))


def _crop(volume: np.ndarray) -> np.ndarray:
    margin = int(0.15 * volume.shape[1])
    return volume[:, margin:-margin, margin:-margin].copy()


# --- code-level analysis helpers --------------------------------------------


def _flipped_bits(a: int, b: int) -> set[int]:
    return {i for i in range(64) if ((a >> i) & 1) != ((b >> i) & 1)}


def _weakest_bits(fingerprint, k: int = WEAK_BITS) -> set[int]:
    return set(np.argsort(fingerprint.confidences, kind="stable")[:k].tolist())


# --- descriptor tests --------------------------------------------------------


def test_fingerprint_is_deterministic(phantom_volume: np.ndarray):
    a = compute_fingerprint(phantom_volume)
    b = compute_fingerprint(phantom_volume)
    assert a.code == b.code
    assert np.array_equal(a.confidences, b.confidences)
    assert a.confidences.shape == (64,)


def test_code_survives_resampling(phantom_volume: np.ndarray):
    original = compute_fingerprint(phantom_volume)
    for factor in (180 / 256, 320 / 256):
        query = compute_fingerprint(_resample(phantom_volume, factor))
        flips = _flipped_bits(original.code, query.code)
        # Every flipped bit must be reachable by weak-bit enumeration at query time.
        assert flips <= _weakest_bits(query), (
            f"factor {factor}: flips {sorted(flips)} not all within the "
            f"{WEAK_BITS} weakest bits {sorted(_weakest_bits(query))}"
        )


def test_code_survives_rotation_translation(phantom_volume: np.ndarray):
    original = compute_fingerprint(phantom_volume)
    query = compute_fingerprint(_rotate_translate(phantom_volume))
    flips = _flipped_bits(original.code, query.code)
    assert flips <= _weakest_bits(query)


def test_code_survives_moderate_crop(phantom_volume: np.ndarray):
    original = compute_fingerprint(phantom_volume)
    query = compute_fingerprint(_crop(phantom_volume))
    flips = _flipped_bits(original.code, query.code)
    assert flips <= _weakest_bits(query)


def test_affine_distortion_flips_strong_bits(phantom_volume: np.ndarray):
    original = compute_fingerprint(phantom_volume)
    for name, distorted in (
        ("shear", _shear(phantom_volume)),
        ("stretch", _stretch(phantom_volume)),
    ):
        query = compute_fingerprint(distorted)
        flips = _flipped_bits(original.code, query.code)
        # At least one strong (non-enumerable) bit must flip so lookup fails closed.
        assert not flips <= _weakest_bits(query), f"{name} stayed within weak bits"


def test_degenerate_images_raise(phantom_volume: np.ndarray):
    with pytest.raises(FingerprintError):
        compute_fingerprint(np.zeros((64, 64)))
    with pytest.raises(FingerprintError):
        compute_fingerprint(np.zeros((2, 16, 16)))
    with pytest.raises(FingerprintError):
        compute_fingerprint(np.zeros((2, 2, 2, 2)))
