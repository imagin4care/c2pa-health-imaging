"""Key derivation and payload authentication.

Vendored from the MedTrace project (``medtrace.watermarking.image2d.keyed.crypto``,
Apache-2.0, MedTrace contributors).
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from hashlib import sha256

MAC_BYTE_LEN = 8
BODY_BYTE_LEN = 16  # raw provenance id (uuid4 bytes)
SIGNED_BYTE_LEN = BODY_BYTE_LEN + MAC_BYTE_LEN
# The embedded frame is the signed body with no padding: every extra bit costs
# another chunk, and chunks are the scarce resource in a volume.
PAYLOAD_BYTE_LEN = SIGNED_BYTE_LEN
PAYLOAD_BIT_LEN = PAYLOAD_BYTE_LEN * 8
# Volumes carry the mark on every slice, so redundancy comes from cross-slice
# majority voting rather than repeated bits; per-slice repetition would exceed
# the mid-frequency coefficient budget on small slices.
BIT_REDUNDANCY = 1


@dataclass(frozen=True)
class DerivedKeys:
    """Embedding parameters derived from the project secret; never persisted."""

    pattern_seed: int
    mac_key: bytes


def derive_keys(project_secret: str, project_id: str) -> DerivedKeys:
    if not project_secret:
        raise ValueError("project_secret must not be empty")
    if not project_id:
        raise ValueError("project_id must not be empty")

    master = hmac.new(
        project_secret.encode("utf-8"),
        f"c2pa-health-fmt:{project_id}".encode(),
        sha256,
    ).digest()
    return DerivedKeys(
        pattern_seed=int.from_bytes(master[:8], "big"),
        mac_key=master[8:24],
    )


def sign_body(body: bytes, *, mac_key: bytes, project_id: str) -> bytes:
    mac = hmac.new(mac_key, project_id.encode("utf-8") + body, sha256).digest()[:MAC_BYTE_LEN]
    return body + mac


def verify_signed_frame(frame: bytes, *, mac_key: bytes, project_id: str) -> bytes | None:
    """Return the payload body when the MAC is valid, else None."""
    if len(frame) < SIGNED_BYTE_LEN:
        return None
    body = frame[:BODY_BYTE_LEN]
    tag = frame[BODY_BYTE_LEN:SIGNED_BYTE_LEN]
    expected = hmac.new(mac_key, project_id.encode("utf-8") + body, sha256).digest()[
        :MAC_BYTE_LEN
    ]
    if not hmac.compare_digest(tag, expected):
        return None
    return body


def pack_signed_frame(body: bytes, *, mac_key: bytes, project_id: str) -> bytes:
    return sign_body(body, mac_key=mac_key, project_id=project_id).ljust(
        PAYLOAD_BYTE_LEN, b"\x00"
    )


def expand_bits(bits: list[int], *, redundancy: int = BIT_REDUNDANCY) -> list[int]:
    expanded: list[int] = []
    for bit in bits:
        expanded.extend([bit] * redundancy)
    return expanded


def collapse_bits(bits: list[int], *, redundancy: int = BIT_REDUNDANCY) -> list[int]:
    if len(bits) % redundancy:
        raise ValueError("bit length must be a multiple of redundancy")
    collapsed: list[int] = []
    for i in range(0, len(bits), redundancy):
        chunk = bits[i : i + redundancy]
        collapsed.append(1 if sum(chunk) >= (redundancy // 2 + 1) else 0)
    return collapsed


def bytes_to_bits(data: bytes) -> list[int]:
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    if len(bits) % 8:
        raise ValueError("bit length must be a multiple of 8")
    out = bytearray()
    for i in range(0, len(bits), 8):
        value = 0
        for bit in bits[i : i + 8]:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def payload_to_bits(
    body: bytes,
    *,
    mac_key: bytes,
    project_id: str,
    redundancy: int = BIT_REDUNDANCY,
) -> list[int]:
    frame = pack_signed_frame(body, mac_key=mac_key, project_id=project_id)
    bits = bytes_to_bits(frame)
    if len(bits) != PAYLOAD_BIT_LEN:
        raise ValueError("unexpected payload bit length")
    return expand_bits(bits, redundancy=redundancy)
