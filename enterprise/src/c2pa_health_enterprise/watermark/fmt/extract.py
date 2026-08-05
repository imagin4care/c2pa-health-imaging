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
    error: str | None = None


def read_slice_contrasts(
    slice_2d: np.ndarray,
    *,
    pairs: list[tuple[int, int]],
    masks: list[np.ndarray],
) -> np.ndarray:
    """Read one slice's per-bit cell contrasts.

    Returns signed confidences rather than hard bits so that evidence from every
    slice carrying a chunk can be summed: a slice that read a bit weakly cannot
    outvote several that read it strongly. Contrasts are scaled to unit spread so
    a high-contrast slice does not dominate the sum.
    """
    spectrum = np.fft.fftshift(np.fft.fft2(slice_2d.astype(np.float64)))
    log_magnitude = np.log1p(np.abs(spectrum))
    means = np.array([log_magnitude[mask].mean() for mask in masks], dtype=np.float64)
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

    slice_contrasts = [
        read_slice_contrasts(work[z], pairs=pairs, masks=masks)
        for z in range(work.shape[0])
    ]

    # Slice z carried chunk (z - offset) % chunk_count for some unknown offset;
    # try each rotation and keep the one whose HMAC verifies.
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
            )

    return ExtractResult(
        success=False,
        slices_examined=work.shape[0],
        chunks_required=plan.chunk_count,
        error="no authenticated watermark found (absent, damaged, or wrong secret)",
    )
