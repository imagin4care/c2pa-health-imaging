"""Keyed Fourier-Mellin watermark embedding for medical volumes."""

from __future__ import annotations

import numpy as np

from c2pa_health_enterprise.watermark.fmt.cells import (
    CellCapacityError,
    CellLattice,
    best_lattice,
    cell_masks,
    pair_order,
)
from c2pa_health_enterprise.watermark.fmt.chunking import ChunkPlan, plan_chunks
from c2pa_health_enterprise.watermark.fmt.crypto import (
    PAYLOAD_BIT_LEN,
    bytes_to_bits,
    derive_keys,
    pack_signed_frame,
)

# Cell contrast depth. 0.3 reads back every bit exactly on 256x256 and larger
# slices while keeping the change to a couple of intensity levels; 0.15 already
# starts losing bits on smaller slices.
#
# Much weaker marks are not usable for carrying a payload. A sub-0.01 contrast does
# reach the pixels (it moves ~11% of them by a level or two on 16-bit MR), but
# recovering an authenticated payload from it fails: anatomy is correlated from
# slice to slice, so host structure does not average out of the accumulated
# evidence the way independent noise would. Measured on a 288x512x512 MR volume,
# fixed-strength embedding failed to authenticate at every alpha up to 0.2, and
# secret-signed per-slice spreading -- which does cancel host bias -- still only
# reached ~0.69 bit accuracy at alpha=0.008, against the 192-of-192 correct bits an
# HMAC needs. Sub-0.01 strengths therefore suit mark *detection*, not payload
# recovery; that would need host-cancelling spreading plus error-correcting coding.
DEFAULT_ALPHA = 0.3

# Each chunk must be carried by at least this many slices so majority voting can
# actually outvote a bad read.
MIN_SLICES_PER_CHUNK = 3

# Per-slice contrast escalation when a slice does not decode at the base strength.
# Capped below 1.0: at alpha >= 1 the paired cell's factor (1 - alpha) turns
# negative, which is not a magnitude and cannot be inverted on removal.
ALPHA_GROWTH = 1.6
MAX_ALPHA = 0.9
MAX_ALPHA_ATTEMPTS = 6


class WatermarkCapacityError(ValueError):
    """Raised when a volume is too small to carry the payload."""


def embed_slice_bits(
    slice_2d: np.ndarray,
    bits: list[int],
    *,
    lattice: CellLattice,
    pairs: list[tuple[int, int]],
    masks: list[np.ndarray],
    alpha: float = DEFAULT_ALPHA,
) -> np.ndarray:
    """Write bits into one slice as contrasts between paired Mellin cells."""
    spectrum = np.fft.fftshift(np.fft.fft2(slice_2d.astype(np.float64)))
    magnitude = np.abs(spectrum)
    phase = np.angle(spectrum)

    for bit, (cell_a, cell_b) in zip(bits, pairs, strict=False):
        sign = 1.0 if bit else -1.0
        magnitude[masks[cell_a]] *= 1.0 + alpha * sign
        magnitude[masks[cell_b]] *= 1.0 - alpha * sign

    spatial = np.real(np.fft.ifft2(np.fft.ifftshift(magnitude * np.exp(1j * phase))))

    dtype = slice_2d.dtype
    lo, hi = float(np.min(slice_2d)), float(np.max(slice_2d))
    if np.issubdtype(dtype, np.integer):
        info = np.iinfo(dtype)
        lo, hi = max(lo, float(info.min)), min(hi, float(info.max))
        return np.rint(np.clip(spatial, lo, hi)).astype(dtype)
    return np.clip(spatial, lo, hi).astype(dtype)


def embed_slice_verified(
    slice_2d: np.ndarray,
    bits: list[int],
    *,
    lattice: CellLattice,
    pairs: list[tuple[int, int]],
    masks: list[np.ndarray],
    alpha: float = DEFAULT_ALPHA,
) -> tuple[np.ndarray, float]:
    """Embed, read back, and raise the contrast until the slice decodes exactly.

    How much contrast a slice needs depends on its content: smooth slices decode
    at the base strength, while detailed anatomy masks the mark and needs more.
    Verifying each slice against its own read-back means quiet slices are barely
    touched instead of every slice paying the worst case, and rounding back to
    the integer pixel type is included in the check.
    """
    # Imported here rather than at module scope: extract imports choose_slice_axis
    # from this module, so a top-level import would be circular.
    from c2pa_health_enterprise.watermark.fmt.extract import read_slice_contrasts

    expected = np.asarray(bits, dtype=int)
    work_alpha = alpha
    marked = slice_2d
    for _ in range(MAX_ALPHA_ATTEMPTS):
        marked = embed_slice_bits(
            slice_2d, bits, lattice=lattice, pairs=pairs, masks=masks, alpha=work_alpha
        )
        contrasts = read_slice_contrasts(marked, pairs=pairs, masks=masks)
        if np.array_equal((contrasts > 0).astype(int)[: expected.size], expected):
            return marked, work_alpha
        work_alpha = min(work_alpha * ALPHA_GROWTH, MAX_ALPHA)
    return marked, work_alpha


def choose_slice_axis(volume: np.ndarray) -> int:
    """Slice along the axis leaving the largest in-plane cross-section.

    Cell reliability depends on how many spectrum coefficients each cell holds,
    so the biggest available plane is always the right one to watermark.
    """
    areas = [
        (np.prod([d for i, d in enumerate(volume.shape) if i != axis]), -axis)
        for axis in range(volume.ndim)
    ]
    return -max(areas)[1]


def embed_volume(
    volume: np.ndarray,
    payload_body: bytes,
    *,
    project_secret: str,
    project_id: str,
    alpha: float = DEFAULT_ALPHA,
    verify: bool = True,
    slice_axis: int | None = None,
) -> np.ndarray:
    """Embed an HMAC-authenticated payload across the slices of a volume.

    With ``verify`` set, each slice's contrast is raised until that slice decodes
    on its own, which is what makes detailed anatomy readable. Turn it off to hold
    every slice at exactly ``alpha`` -- weaker and content-dependent, but the
    strength is then known rather than per-slice, which some workflows prefer.
    """
    keys = derive_keys(project_secret, project_id)
    frame = pack_signed_frame(
        payload_body, mac_key=keys.mac_key, project_id=project_id
    )
    frame_bits = bytes_to_bits(frame)

    if volume.ndim == 2:
        work = volume[np.newaxis]
        axis = 0
    else:
        axis = choose_slice_axis(volume) if slice_axis is None else slice_axis
        work = np.moveaxis(volume, axis, 0)

    try:
        lattice = best_lattice((work.shape[1], work.shape[2]))
    except CellCapacityError as exc:
        raise WatermarkCapacityError(str(exc)) from exc

    try:
        plan = plan_chunks(PAYLOAD_BIT_LEN, lattice.bit_capacity)
    except ValueError as exc:
        raise WatermarkCapacityError(str(exc)) from exc
    if work.shape[0] < plan.chunk_count * MIN_SLICES_PER_CHUNK:
        raise WatermarkCapacityError(
            f"volume has {work.shape[0]} slices of {work.shape[1]}x{work.shape[2]}, "
            f"carrying {lattice.bit_capacity} bits each; the payload needs "
            f"{plan.chunk_count} chunks with at least {MIN_SLICES_PER_CHUNK} slices "
            f"per chunk ({plan.chunk_count * MIN_SLICES_PER_CHUNK} slices). Use a "
            "volume with larger in-plane dimensions."
        )

    pairs = pair_order(lattice, pattern_seed=keys.pattern_seed)
    masks = cell_masks(lattice)

    out = np.empty_like(work)
    for z in range(work.shape[0]):
        bits = plan.chunk_bits(frame_bits, z % plan.chunk_count)
        if verify:
            out[z], _ = embed_slice_verified(
                work[z], bits, lattice=lattice, pairs=pairs, masks=masks, alpha=alpha
            )
        else:
            out[z] = embed_slice_bits(
                work[z], bits, lattice=lattice, pairs=pairs, masks=masks, alpha=alpha
            )

    if volume.ndim == 2:
        return out[0]
    return np.moveaxis(out, 0, axis)


def describe_capacity(volume: np.ndarray) -> tuple[CellLattice, ChunkPlan]:
    """Report the lattice and chunk plan a volume would use (for diagnostics)."""
    work = volume[np.newaxis] if volume.ndim == 2 else np.moveaxis(
        volume, choose_slice_axis(volume), 0
    )
    lattice = best_lattice((work.shape[1], work.shape[2]))
    return lattice, plan_chunks(PAYLOAD_BIT_LEN, lattice.bit_capacity)
