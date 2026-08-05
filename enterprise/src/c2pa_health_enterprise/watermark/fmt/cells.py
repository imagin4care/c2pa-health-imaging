"""Fourier-Mellin cell lattice over the Fourier magnitude spectrum.

The watermark lives on a **log-polar (Mellin) lattice** laid over the centered
FFT magnitude: cells are indexed by angle and by log-radius. That is the
Fourier-Mellin construction — an image rotation moves the mark by whole angular
cells and a scale change moves it radially, instead of destroying it the way a
spatial-domain mark would.

Cells are addressed directly on the Cartesian spectrum rather than through a
resampled log-polar image, so the same coefficients are written and read back
without interpolation loss.

Angles are taken modulo pi so every cell is its own 180-degree mirror, which
keeps the modified magnitude conjugate-symmetric — otherwise the inverse FFT's
real part would cancel the mark.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

# Mid-band radii as a fraction of the spectrum half-size. Below this the
# spectrum carries bulk anatomy contrast; above it, detail that resampling and
# recompression discard first.
RADIUS_INNER_FRAC = 0.06
RADIUS_OUTER_FRAC = 0.45

# A cell needs enough coefficients for its mean to be a stable statistic. Below
# roughly 32 the per-slice read starts dropping bits, and losing bits costs more
# than the extra capacity a finer grid would buy.
MIN_CELL_COEFFICIENTS = 32

# Candidate (angular, radial) divisions, richest first.
_GRID_CANDIDATES: tuple[tuple[int, int], ...] = (
    (24, 8),
    (16, 6),
    (12, 6),
    (8, 4),
    (6, 4),
    (4, 2),
)


class CellCapacityError(ValueError):
    """Raised when a slice is too small to carry a usable cell lattice."""


@dataclass(frozen=True)
class CellLattice:
    """A log-polar cell partition of one slice's magnitude spectrum."""

    labels: np.ndarray  # cell index per spectrum coefficient, -1 outside the band
    angular_divisions: int
    radial_divisions: int

    @property
    def cell_count(self) -> int:
        return self.angular_divisions * self.radial_divisions

    @property
    def bit_capacity(self) -> int:
        """Bits per slice: cells are used in differential pairs."""
        return self.cell_count // 2


def build_lattice(
    shape: tuple[int, int],
    angular: int,
    radial: int,
    *,
    outer_frac: float = RADIUS_OUTER_FRAC,
) -> CellLattice:
    """Partition the mid-band of a centered spectrum into log-polar cells."""
    h, w = shape
    yy, xx = np.mgrid[:h, :w]
    dy, dx = yy - h // 2, xx - w // 2
    radius = np.sqrt(dy**2 + dx**2)
    max_radius = min(h, w) / 2.0
    inner = RADIUS_INNER_FRAC * max_radius
    outer = outer_frac * max_radius
    if outer <= inner:
        raise CellCapacityError(f"slice {h}x{w} is too small for a mid-band lattice")

    in_band = (radius >= inner) & (radius <= outer)
    log_radius = np.zeros_like(radius)
    log_radius[in_band] = np.log(radius[in_band] / inner) / np.log(outer / inner)
    radial_index = np.clip((log_radius * radial).astype(int), 0, radial - 1)

    angle = np.mod(np.arctan2(dy, dx), np.pi)
    angular_index = np.clip((angle / np.pi * angular).astype(int), 0, angular - 1)

    labels = np.where(in_band, angular_index * radial + radial_index, -1)
    return CellLattice(labels=labels, angular_divisions=angular, radial_divisions=radial)


def best_lattice(
    shape: tuple[int, int], *, outer_frac: float = RADIUS_OUTER_FRAC
) -> CellLattice:
    """Return the richest lattice whose cells all hold enough coefficients."""
    for angular, radial in _GRID_CANDIDATES:
        try:
            lattice = build_lattice(shape, angular, radial, outer_frac=outer_frac)
        except CellCapacityError:
            continue
        counts = np.bincount(
            lattice.labels[lattice.labels >= 0].ravel(),
            minlength=lattice.cell_count,
        )
        if counts.size == lattice.cell_count and counts.min() >= MIN_CELL_COEFFICIENTS:
            return lattice
    raise CellCapacityError(
        f"slice {shape[0]}x{shape[1]} is too small for Fourier-Mellin watermarking; "
        f"every cell needs at least {MIN_CELL_COEFFICIENTS} spectrum coefficients"
    )


def cell_masks(lattice: CellLattice) -> list[np.ndarray]:
    """Boolean mask per cell index."""
    return [lattice.labels == index for index in range(lattice.cell_count)]


def pair_order(lattice: CellLattice, *, pattern_seed: int) -> list[tuple[int, int]]:
    """Secret-derived assignment of cell pairs to payload bits.

    Each bit is carried by the contrast between two cells that are adjacent in
    angle at the same radius, so local spectrum structure cancels in the
    difference. The pairing order is drawn from the project secret, so an
    attacker cannot tell which contrast encodes which bit.
    """
    pairs = [(2 * i, 2 * i + 1) for i in range(lattice.cell_count // 2)]
    rng = np.random.default_rng(pattern_seed)
    order = rng.permutation(len(pairs))
    flips = rng.integers(0, 2, size=len(pairs))
    return [
        (pairs[int(k)][1], pairs[int(k)][0]) if flips[i] else pairs[int(k)]
        for i, k in enumerate(order)
    ]
