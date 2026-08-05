"""Robust invariant fingerprint of a medical image.

Pipeline (transform-invariant by design):

1. **Isotropic canonicalize.** Scale the input so its *larger* dimension
   maps to ``CANONICAL_SIZE`` using a single scalar zoom factor -- not
   independent per-axis factors -- then center-pad/crop to a
   ``CANONICAL_SIZE`` x ``CANONICAL_SIZE`` square. A single scale factor
   preserves aspect-ratio-changing distortions (shear, anisotropic
   stretch) instead of erasing them. An earlier per-axis-resize version
   canceled a 1.3x horizontal stretch almost exactly (0.9999 pixel
   correlation between canonicalized original and canonicalized-stretched
   images), because ``zoom(pixels, (256/h, 256/w))`` is close to the exact
   inverse of a stretch applied before it -- no downstream spectral choice
   can recover a signal erased at this step. Z-score normalize and apply a
   2-D Hann window to suppress edge/padding artifacts.
2. **2-D FFT magnitude** (``fftshift``) -- translation falls out.
3. **Gaussian-blur the magnitude spectrum** (sigma = ``SPECTRUM_BLUR_SIGMA``
   pixels) before resampling. Crop and resample perturb individual
   spectral bins directly (crop discards the periphery, changing
   high-frequency content; resample changes sample-grid alignment).
   Blurring trades a little discriminative power for a lot of bin-level
   stability -- without it, a moderate center-crop alone flips 12+
   high-confidence bits, more than the weak-bit budget can absorb.
4. **Log-polar resample** (``N_ANGLES`` x ``N_RADII``) -- rotation and
   uniform scale become axis shifts on this grid.
5. **Per-row (per-angle) normalization.** Divide each angular row by its
   mean radial magnitude. This removes overall per-angle energy drift
   (which resampling/crop perturb) while preserving the *shape* of the
   radial profile, which shear/stretch distort non-cyclically -- so it
   improves resample/crop robustness without also hiding the affine
   distortions the descriptor must still catch.
6. **Second FFT magnitude** over the (blurred, row-normalized) log-polar
   grid -- the axis shifts from step 4 fall out (shift theorem), giving
   rotation/scale invariance.
7. **``CODE_GRID`` x ``CODE_GRID`` coarse low-frequency corner** of that
   spectrum -> ``CODE_BITS`` features, log-compressed.
8. **Median-threshold** into a ``CODE_BITS``-bit code with a per-bit
   confidence (normalized distance from the median).

Shear and anisotropic scaling still distort the angular axis
*non-cyclically*, so they still flip several high-confidence bits even
after blurring and row-normalization: a fingerprint of an
affine-distorted image does not resolve to the original record --
lookups fail closed by design.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from scipy import ndimage

CANONICAL_SIZE = 256
N_ANGLES = 64
N_RADII = 32
INNER_FRAC = 0.05
OUTER_FRAC = 0.45
CODE_GRID = 8
CODE_BITS = CODE_GRID * CODE_GRID

# Gaussian sigma (in FFT-magnitude pixels) used to smooth the spectrum
# before log-polar resampling. Trades a little discriminative power for
# stability against crop/resample bin-level perturbation; see module
# docstring step 3. Tuned empirically against the invariance/affine test
# suite -- values in roughly [3.5, 6.0] all pass; 5.0 sits mid-band.
SPECTRUM_BLUR_SIGMA = 5.0

__all__ = [
    "CANONICAL_SIZE",
    "CODE_BITS",
    "CODE_GRID",
    "Fingerprint",
    "FingerprintError",
    "compute_fingerprint",
]


class FingerprintError(ValueError):
    """Raised when an image cannot produce a stable fingerprint."""


@dataclass(frozen=True)
class Fingerprint:
    """A 64-bit invariant code plus per-bit quantization confidence."""

    code: int
    confidences: np.ndarray  # shape (CODE_BITS,), floats in [0, 1]

    def bit(self, i: int) -> int:
        return (self.code >> i) & 1


def compute_fingerprint(pixels: np.ndarray) -> Fingerprint:
    """Fingerprint a 2-D slice or 3-D volume of pixel data."""
    image = _canonicalize(np.asarray(pixels, dtype=np.float64))
    spectrum = np.abs(np.fft.fftshift(np.fft.fft2(image)))
    spectrum = ndimage.gaussian_filter(spectrum, SPECTRUM_BLUR_SIGMA)
    grid = _log_polar(spectrum)
    grid = _normalize_rows(grid)
    invariant = np.abs(np.fft.fft2(np.log1p(grid)))
    features = np.log1p(invariant[:CODE_GRID, :CODE_GRID]).ravel()
    return _quantize(features)


def _canonicalize(pixels: np.ndarray) -> np.ndarray:
    if pixels.ndim == 3:
        # In-plane transforms applied to every slice commute with the mean.
        pixels = pixels.mean(axis=0)
    if pixels.ndim != 2:
        raise FingerprintError(f"expected a 2-D or 3-D array, got {pixels.ndim}-D")
    h, w = pixels.shape
    if min(h, w) < 32:
        raise FingerprintError(f"image {h}x{w} is too small to fingerprint")

    # Isotropic resize: one scale factor for both axes (fit the larger
    # dimension to CANONICAL_SIZE), not independent per-axis factors. This
    # is what lets aspect-ratio-changing distortions (shear, anisotropic
    # stretch) survive into the spectral pipeline -- see module docstring.
    scale = CANONICAL_SIZE / max(h, w)
    new_h = max(1, int(round(h * scale)))
    new_w = max(1, int(round(w * scale)))
    resized = ndimage.zoom(pixels, (new_h / h, new_w / w), order=1)

    resized = _center_crop(resized, CANONICAL_SIZE, CANONICAL_SIZE)
    resized = _center_pad(resized, CANONICAL_SIZE, CANONICAL_SIZE)

    image = np.zeros((CANONICAL_SIZE, CANONICAL_SIZE), dtype=np.float64)
    rh, rw = resized.shape
    top = (CANONICAL_SIZE - rh) // 2
    left = (CANONICAL_SIZE - rw) // 2
    image[top : top + rh, left : left + rw] = resized

    std = float(image.std())
    if std == 0.0:
        raise FingerprintError("constant image has no fingerprint")
    image = (image - image.mean()) / std
    window = np.hanning(CANONICAL_SIZE)
    return np.asarray(image * np.outer(window, window))


def _center_crop(array: np.ndarray, max_h: int, max_w: int) -> np.ndarray:
    h, w = array.shape
    if h > max_h:
        top = (h - max_h) // 2
        array = array[top : top + max_h, :]
        h = max_h
    if w > max_w:
        left = (w - max_w) // 2
        array = array[:, left : left + max_w]
    return array


def _center_pad(array: np.ndarray, target_h: int, target_w: int) -> np.ndarray:
    h, w = array.shape
    if h >= target_h and w >= target_w:
        return array
    pad_top = max(0, (target_h - h) // 2)
    pad_bottom = max(0, target_h - h - pad_top)
    pad_left = max(0, (target_w - w) // 2)
    pad_right = max(0, target_w - w - pad_left)
    return np.pad(array, ((pad_top, pad_bottom), (pad_left, pad_right)), mode="edge")


def _log_polar(spectrum: np.ndarray) -> np.ndarray:
    """Sample the centered magnitude on N_ANGLES x N_RADII log-polar points."""
    center = CANONICAL_SIZE / 2.0
    max_radius = CANONICAL_SIZE / 2.0
    radii = (
        INNER_FRAC
        * max_radius
        * (OUTER_FRAC / INNER_FRAC) ** (np.arange(N_RADII) / (N_RADII - 1))
    )
    angles = np.arange(N_ANGLES) * np.pi / N_ANGLES  # magnitude is 180deg-symmetric
    rr, aa = np.meshgrid(radii, angles)
    ys = center + rr * np.sin(aa)
    xs = center + rr * np.cos(aa)
    return np.asarray(ndimage.map_coordinates(spectrum, [ys, xs], order=1))


def _normalize_rows(grid: np.ndarray) -> np.ndarray:
    """Divide each angular row by its mean radial magnitude.

    Removes per-angle energy drift introduced by crop/resample while
    preserving the radial *shape* that shear/stretch distort. See module
    docstring step 5.
    """
    row_mean = grid.mean(axis=1, keepdims=True)
    return np.asarray(grid / np.maximum(row_mean, 1e-9))


def _quantize(features: np.ndarray) -> Fingerprint:
    median = float(np.median(features))
    deviation = features - median
    scale = float(np.max(np.abs(deviation)))
    if scale == 0.0:
        raise FingerprintError("degenerate spectrum: all features identical")
    confidences = np.abs(deviation) / scale
    code = 0
    for i, above in enumerate(deviation > 0):
        if above:
            code |= 1 << i
    return Fingerprint(code=code, confidences=confidences)
