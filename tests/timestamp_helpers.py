"""Shared helpers for exercising RFC 3161 timestamps offline in tests."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from c2pa_health_imaging.crypto.keys import generate_keypair
from c2pa_health_imaging.crypto.timestamp import (
    Timestamper,
    build_timestamp_request,
    issue_timestamp_token,
)


def local_timestamper(
    key,
    cert,
    *,
    gen_time: datetime | None = None,
    hash_algorithm: str = "sha256",
) -> Timestamper:
    """Return a :data:`Timestamper` backed by an in-process RFC 3161 issuer."""

    def _timestamper(message: bytes) -> bytes:
        request = build_timestamp_request(message, hash_algorithm=hash_algorithm)
        return issue_timestamp_token(request, key=key, cert=cert, gen_time=gen_time)

    return _timestamper


def make_tsa(subject: str = "Test TSA") -> tuple[Callable[[bytes], bytes], object, object]:
    """Create a TSA keypair and a timestamper bound to it."""
    key, cert = generate_keypair(subject)
    return local_timestamper(key, cert), key, cert
