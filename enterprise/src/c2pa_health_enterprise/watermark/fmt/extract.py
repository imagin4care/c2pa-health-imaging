"""Blind keyed Fourier-Mellin watermark extraction.

Extraction needs the pixels and the project secret — nothing else. Recovered
bits are accepted only if the HMAC over the reassembled frame verifies, so a
wrong secret, a scrubbed mark, or a forged pattern all fail closed rather than
returning a plausible-looking id.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

import numpy as np

from c2pa_health_enterprise.watermark.fmt.cells import (
    CellCapacityError,
    best_lattice,
    cell_masks,
    pair_order,
)
from c2pa_health_enterprise.watermark.fmt.chunking import plan_chunks
from c2pa_health_enterprise.watermark.fmt.crypto import (
    PAYLOAD_BIT_LEN,
    bits_to_bytes,
    derive_keys,
    verify_signed_frame,
)
from c2pa_health_enterprise.watermark.fmt.embed import choose_slice_axis


@dataclass(frozen=True)
class ExtractResult:
    """Outcome of a blind extraction attempt."""

    success: bool
    payload_body: bytes | None = None
    slices_examined: int = 0
    chunks_recovered: int = 0
    chunks_required: int = 0
    angular_shift: int = 0
    """Whole-cell rotation the mark was found at; non-zero means the image was rotated."""
    error: str | None = None


def read_cell_means(slice_2d: np.ndarray, masks: list[np.ndarray]) -> np.ndarray:
    """Mean log-magnitude per Mellin cell for one slice."""
    spectrum = np.fft.fftshift(np.fft.fft2(slice_2d.astype(np.float64)))
    log_magnitude = np.log1p(np.abs(spectrum))
    return np.array([log_magnitude[mask].mean() for mask in masks], dtype=np.float64)


def contrasts_from_means(
    means: np.ndarray,
    pairs: list[tuple[int, int]],
    *,
    radial_divisions: int,
    angular_divisions: int,
    angular_shift: int = 0,
) -> np.ndarray:
    """Per-bit contrasts, optionally reading the lattice rotated by whole cells.

    Rotating the image rotates its magnitude spectrum, which moves the mark by
    whole angular cells rather than destroying it — the Fourier-Mellin property.
    Reading at a shifted angular offset therefore recovers a rotated image, and
    the shift costs nothing beyond re-indexing the cell means already computed.

    Returns signed confidences rather than hard bits so evidence from every slice
    carrying a chunk can be summed, scaled to unit spread so a high-contrast slice
    does not dominate.
    """

    def shifted(cell: int) -> int:
        angular, radial = divmod(cell, radial_divisions)
        return ((angular + angular_shift) % angular_divisions) * radial_divisions + radial

    contrasts = np.array(
        [means[shifted(a)] - means[shifted(b)] for a, b in pairs], dtype=np.float64
    )
    spread = float(np.std(contrasts))
    return contrasts / spread if spread > 1e-12 else contrasts


def read_slice_contrasts(
    slice_2d: np.ndarray,
    *,
    pairs: list[tuple[int, int]],
    masks: list[np.ndarray],
) -> np.ndarray:
    """Read one slice's per-bit cell contrasts at the unrotated orientation."""
    means = read_cell_means(slice_2d, masks)
    contrasts = np.array([means[a] - means[b] for a, b in pairs], dtype=np.float64)
    spread = float(np.std(contrasts))
    return contrasts / spread if spread > 1e-12 else contrasts


def extract_volume(
    volume: np.ndarray,
    *,
    project_secret: str,
    project_id: str,
    slice_axis: int | None = None,
) -> ExtractResult:
    """Recover and authenticate a payload from a watermarked volume."""
    try:
        keys = derive_keys(project_secret, project_id)
    except ValueError as exc:
        return ExtractResult(success=False, error=str(exc))

    if volume.ndim == 2:
        work = volume[np.newaxis]
    else:
        axis = choose_slice_axis(volume) if slice_axis is None else slice_axis
        work = np.moveaxis(volume, axis, 0)

    try:
        lattice = best_lattice((work.shape[1], work.shape[2]))
        plan = plan_chunks(PAYLOAD_BIT_LEN, lattice.bit_capacity)
    except (CellCapacityError, ValueError) as exc:
        return ExtractResult(success=False, error=str(exc))

    pairs = pair_order(lattice, pattern_seed=keys.pattern_seed)
    masks = cell_masks(lattice)

    cell_means = [read_cell_means(work[z], masks) for z in range(work.shape[0])]

    # Two unknowns: which angular offset the image sits at (an in-plane rotation
    # moves the mark by whole cells) and which chunk slice 0 carried (leading
    # slices may have been cropped). Both are small, so try each combination and
    # keep the one whose HMAC verifies.
    for angular_shift in range(lattice.angular_divisions):
        slice_contrasts = [
            contrasts_from_means(
                means,
                pairs,
                radial_divisions=lattice.radial_divisions,
                angular_divisions=lattice.angular_divisions,
                angular_shift=angular_shift,
            )
            for means in cell_means
        ]
        for offset in range(plan.chunk_count):
            evidence: dict[int, np.ndarray] = defaultdict(
                lambda: np.zeros(plan.bits_per_slice, dtype=np.float64)
            )
            counts: dict[int, int] = defaultdict(int)
            for z, contrasts in enumerate(slice_contrasts):
                chunk = (z - offset) % plan.chunk_count
                evidence[chunk] += contrasts
                counts[chunk] += 1
            if len(counts) < plan.chunk_count:
                continue

            frame_bits: list[int] = []
            for chunk in range(plan.chunk_count):
                frame_bits.extend(int(value > 0) for value in evidence[chunk])

            body = verify_signed_frame(
                bits_to_bytes(frame_bits[:PAYLOAD_BIT_LEN]),
                mac_key=keys.mac_key,
                project_id=project_id,
            )
            if body is not None:
                return ExtractResult(
                    success=True,
                    payload_body=body,
                    slices_examined=work.shape[0],
                    chunks_recovered=plan.chunk_count,
                    chunks_required=plan.chunk_count,
                    angular_shift=angular_shift,
                )

    return ExtractResult(
        success=False,
        slices_examined=work.shape[0],
        chunks_required=plan.chunk_count,
        error="no authenticated watermark found (absent, damaged, or wrong secret)",
    )
