"""Key-holder watermark removal.

Anyone with the project secret can strip the mark and get the original pixels
back. That matters operationally: a hospital must be able to hand out a clean
study, and a vendor must be able to re-mark a volume without stacking marks.

Removal is the exact inverse of embedding. Embedding multiplied each cell's
Fourier magnitude by ``1 +/- alpha``; removal divides by the same factor, so the
spectrum returns to its original values and the pixels follow. Only the rounding
back to the integer pixel type is not invertible, which leaves a residue of at
most a level or two.

The contrast used per slice is not stored anywhere. Because embedding escalates
through a known ladder of strengths, removal simply tries each rung and keeps the
one that flattens the marked cells best -- so the secret alone is enough.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from c2pa_health_enterprise.watermark.fmt.cells import (
    CellCapacityError,
    CellLattice,
    best_lattice,
    cell_masks,
    pair_order,
)
from c2pa_health_enterprise.watermark.fmt.chunking import plan_chunks
from c2pa_health_enterprise.watermark.fmt.crypto import (
    PAYLOAD_BIT_LEN,
    bytes_to_bits,
    derive_keys,
    pack_signed_frame,
)
from c2pa_health_enterprise.watermark.fmt.embed import (
    ALPHA_GROWTH,
    DEFAULT_ALPHA,
    MAX_ALPHA,
    MAX_ALPHA_ATTEMPTS,
    choose_slice_axis,
)
from c2pa_health_enterprise.watermark.fmt.extract import extract_volume


@dataclass(frozen=True)
class RemoveResult:
    """Outcome of a removal attempt."""

    success: bool
    volume: np.ndarray | None = None
    payload_body: bytes | None = None
    error: str | None = None


def _alpha_ladder(base: float = DEFAULT_ALPHA) -> list[float]:
    """The strengths embedding can have used, in the order it would have tried them."""
    ladder = [
        min(base * (ALPHA_GROWTH**step), MAX_ALPHA) for step in range(MAX_ALPHA_ATTEMPTS)
    ]
    # Deduplicate once the ladder saturates, and keep only invertible strengths:
    # at alpha >= 1 the paired factor (1 - alpha) is not a positive magnitude.
    return sorted({a for a in ladder if 0 < a < 1.0})


def _strip_slice(
    slice_2d: np.ndarray,
    bits: list[int],
    *,
    pairs: list[tuple[int, int]],
    masks: list[np.ndarray],
    alphas: list[float],
) -> np.ndarray:
    """Undo the cell modulation, choosing the strength that flattens it best."""
    spectrum = np.fft.fftshift(np.fft.fft2(slice_2d.astype(np.float64)))
    magnitude = np.abs(spectrum)
    phase = np.angle(spectrum)

    marked = [(bit, pair) for bit, pair in zip(bits, pairs, strict=False)]
    best_residual = np.inf
    best_magnitude = magnitude

    for alpha in alphas:
        candidate = magnitude.copy()
        for bit, (cell_a, cell_b) in marked:
            sign = 1.0 if bit else -1.0
            candidate[masks[cell_a]] /= 1.0 + alpha * sign
            candidate[masks[cell_b]] /= 1.0 - alpha * sign
        # A correctly-undone slice has no systematic contrast left between the
        # cells that carried each bit.
        log_candidate = np.log1p(candidate)
        residual = 0.0
        for bit, (cell_a, cell_b) in marked:
            gap = log_candidate[masks[cell_a]].mean() - log_candidate[masks[cell_b]].mean()
            residual += abs(gap) if bit else abs(-gap)
        if residual < best_residual:
            best_residual, best_magnitude = residual, candidate

    spatial = np.real(np.fft.ifft2(np.fft.ifftshift(best_magnitude * np.exp(1j * phase))))
    dtype = slice_2d.dtype
    lo, hi = float(np.min(slice_2d)), float(np.max(slice_2d))
    if np.issubdtype(dtype, np.integer):
        info = np.iinfo(dtype)
        lo, hi = max(lo, float(info.min)), min(hi, float(info.max))
        return np.rint(np.clip(spatial, lo, hi)).astype(dtype)
    return np.clip(spatial, lo, hi).astype(dtype)


def remove_volume(
    volume: np.ndarray,
    *,
    project_secret: str,
    project_id: str,
    alpha: float = DEFAULT_ALPHA,
    slice_axis: int | None = None,
) -> RemoveResult:
    """Strip a keyed watermark, returning pixels equivalent to the original.

    The mark must first authenticate under the given secret: removal is refused
    on volumes that are unmarked or marked under a different key, so it cannot be
    used to blindly scrub provenance from someone else's study.
    """
    found = extract_volume(
        volume,
        project_secret=project_secret,
        project_id=project_id,
        slice_axis=slice_axis,
    )
    if not found.success or found.payload_body is None:
        return RemoveResult(
            success=False,
            error=found.error or "no watermark to remove under this project secret",
        )
    if found.angular_shift:
        return RemoveResult(
            success=False,
            payload_body=found.payload_body,
            error=(
                "volume appears rotated relative to the embedded mark; "
                "restore the original orientation before removing"
            ),
        )

    keys = derive_keys(project_secret, project_id)
    frame_bits = bytes_to_bits(
        pack_signed_frame(
            found.payload_body, mac_key=keys.mac_key, project_id=project_id
        )
    )

    if volume.ndim == 2:
        work = volume[np.newaxis]
        axis = 0
    else:
        axis = choose_slice_axis(volume) if slice_axis is None else slice_axis
        work = np.moveaxis(volume, axis, 0)

    try:
        lattice: CellLattice = best_lattice((work.shape[1], work.shape[2]))
        plan = plan_chunks(PAYLOAD_BIT_LEN, lattice.bit_capacity)
    except (CellCapacityError, ValueError) as exc:
        return RemoveResult(success=False, error=str(exc))

    pairs = pair_order(lattice, pattern_seed=keys.pattern_seed)
    masks = cell_masks(lattice)
    alphas = _alpha_ladder(alpha)

    cleaned = np.empty_like(work)
    for z in range(work.shape[0]):
        bits = plan.chunk_bits(frame_bits, z % plan.chunk_count)
        cleaned[z] = _strip_slice(
            work[z], bits, pairs=pairs, masks=masks, alphas=alphas
        )

    restored = cleaned[0] if volume.ndim == 2 else np.moveaxis(cleaned, 0, axis)
    return RemoveResult(
        success=True, volume=restored, payload_body=found.payload_body
    )
