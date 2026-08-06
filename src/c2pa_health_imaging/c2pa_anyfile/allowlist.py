"""Patch the c2pa-python MIME allowlist for the duration of a call."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import c2pa.c2pa as c2pa_mod
from c2pa import C2paError


@contextmanager
def allow_any_mime() -> Iterator[None]:
    """Temporarily accept any MIME type in Builder/Reader format validation.

    Native ``c2pa-rs`` still enforces real constraints (e.g. ``no_embed`` required
    for formats without an asset handler; remote URL not allowed).
    """
    original = c2pa_mod._validate_and_encode_format

    def _accept_any(format_str: str, supported_types: list[str], class_name: str) -> bytes:
        del supported_types, class_name  # allowlist intentionally skipped
        try:
            return format_str.encode("utf-8")
        except UnicodeError as exc:
            raise C2paError.Encoding(f"Invalid UTF-8 characters in input: {exc}") from exc

    c2pa_mod._validate_and_encode_format = _accept_any  # type: ignore[assignment]
    try:
        yield
    finally:
        c2pa_mod._validate_and_encode_format = original  # type: ignore[assignment]
