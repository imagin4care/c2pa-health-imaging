"""HMAC key derivation and weak-bit candidate enumeration.

The repository key is ``HMAC-SHA256(project_secret, project_id || 0x00 ||
code)``: without the secret an outside party can neither compute a valid
lookup key from an image nor forge one that resolves to a record.

A fingerprint is fuzzy — resampling or a moderate crop may flip a few
low-confidence bits. Rather than fuzzy-matching in the database, the query
enumerates flip-subsets of its weakest bits in best-first order (ascending
sum of flipped confidences) and probes the exact-match repository per
candidate. Affine distortion flips high-confidence bits, which enumeration
never reaches, so those lookups exhaust and fail closed.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator
from itertools import combinations

import numpy as np

from c2pa_health_enterprise.fingerprint.descriptor import CODE_BITS, Fingerprint

WEAK_BITS = 12
MAX_PROBES = 4096

__all__ = ["MAX_PROBES", "WEAK_BITS", "candidate_codes", "derive_key"]


def derive_key(code: int, *, project_secret: str, project_id: str) -> str:
    """Derive the repository key for a fingerprint code under the project secret."""
    message = (
        project_id.encode("utf-8") + b"\x00" + code.to_bytes(CODE_BITS // 8, "big")
    )
    return hmac.new(project_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def candidate_codes(
    fingerprint: Fingerprint,
    *,
    weak_bits: int = WEAK_BITS,
    max_candidates: int = MAX_PROBES,
) -> Iterator[int]:
    """Yield candidate codes in decreasing likelihood.

    The exact code comes first (empty flip set, cost 0), then flip-subsets of
    the ``weak_bits`` least-confident bits by ascending total flipped
    confidence.
    """
    weakest = np.argsort(fingerprint.confidences, kind="stable")[:weak_bits]
    costs = fingerprint.confidences[weakest]
    # All 2**weak_bits subsets of the weak-bit set are built and sorted
    # eagerly (4096 at the default weak_bits=12 -- microseconds). max_candidates
    # only truncates the probe list when weak_bits > 12 inflates the subset
    # count beyond it; ordering only affects hit latency (best-first probing),
    # never whether a reachable candidate is found.
    subsets: list[tuple[float, int]] = []
    for size in range(len(weakest) + 1):
        for combo in combinations(range(len(weakest)), size):
            mask = 0
            cost = 0.0
            for j in combo:
                mask |= 1 << int(weakest[j])
                cost += float(costs[j])
            subsets.append((cost, mask))
    subsets.sort(key=lambda item: item[0])
    for _, mask in subsets[:max_candidates]:
        yield fingerprint.code ^ mask
