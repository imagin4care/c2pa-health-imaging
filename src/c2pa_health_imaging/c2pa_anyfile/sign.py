"""Sign arbitrary formats as detached C2PA sidecars via the official SDK."""

from __future__ import annotations

import io
from typing import BinaryIO

from c2pa import Builder, Signer

from c2pa_health_imaging.c2pa_anyfile.allowlist import allow_any_mime


def sign_no_embed(
    builder: Builder,
    signer: Signer,
    format: str,
    source: BinaryIO,
    dest: BinaryIO | None = None,
) -> bytes:
    """Sign ``source`` as a detached manifest store for any MIME ``format``.

    Caller **must** have already called ``builder.set_no_embed()``. Do not set a
    remote URL for formats without an asset handler (native SDK rejects that).

    Returns the ``application/c2pa`` manifest store bytes (sidecar payload).
    """
    out: BinaryIO = dest if dest is not None else io.BytesIO()
    with allow_any_mime():
        return builder.sign(signer, format, source, out)
