"""Split an authenticated payload across the slices of a volume.

One slice rarely holds the whole signed frame, so the frame is cut into chunks
and slice *z* carries chunk ``z % chunk_count``, repeating as the volume allows.
Repetition is what makes the mark durable: every chunk is recovered by majority
vote over all the slices carrying it.

No chunk index is embedded. An index field would consume scarce bits and, worse,
a single flipped index bit would misroute a whole chunk and corrupt another one's
votes. Instead the reader tries every rotation of the assignment and keeps the
one whose HMAC verifies, which also absorbs leading slices being cropped away.
"""

from __future__ import annotations

from dataclasses import dataclass

MAX_CHUNKS = 64


@dataclass(frozen=True)
class ChunkPlan:
    """How a payload frame is distributed over slices."""

    total_bits: int
    bits_per_slice: int
    chunk_count: int

    def chunk_bits(self, bits: list[int], chunk_index: int) -> list[int]:
        """The frame bits carried by one chunk, zero-padded to a full slice."""
        start = chunk_index * self.bits_per_slice
        data = bits[start : start + self.bits_per_slice]
        return data + [0] * (self.bits_per_slice - len(data))


def plan_chunks(total_bits: int, bit_capacity: int) -> ChunkPlan:
    """Fit ``total_bits`` into slices that can each carry ``bit_capacity`` bits."""
    if bit_capacity < 1:
        raise ValueError("slice bit capacity must be positive")
    chunk_count = -(-total_bits // bit_capacity)
    if chunk_count > MAX_CHUNKS:
        raise ValueError(
            f"payload needs {chunk_count} chunks at {bit_capacity} bits per slice, "
            f"above the {MAX_CHUNKS}-chunk limit; slices are too small"
        )
    return ChunkPlan(
        total_bits=total_bits,
        bits_per_slice=bit_capacity,
        chunk_count=chunk_count,
    )
