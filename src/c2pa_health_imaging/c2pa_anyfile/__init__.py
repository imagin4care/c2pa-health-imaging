"""Temporary bypass of c2pa-python MIME allowlists for detached any-file signing.

Official ``c2pa-rs`` (since 0.79.2) can hard-bind unsupported formats when
``set_no_embed()`` is set. ``c2pa-python`` still rejects those MIME types in
``_validate_and_encode_format`` before calling the native library.

This package is a **local stopgap** until upstream Python allows unknown MIME
types for sidecar workflows. Prefer removing it once that lands.
"""

from c2pa_health_imaging.c2pa_anyfile.allowlist import allow_any_mime
from c2pa_health_imaging.c2pa_anyfile.sign import sign_no_embed

__all__ = ["allow_any_mime", "sign_no_embed"]
