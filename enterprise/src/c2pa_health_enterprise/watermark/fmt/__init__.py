"""Keyed Fourier-Mellin watermarking for medical volumes.

Adapted from the MedTrace project (``medtrace.watermarking.image2d.fmt``,
Apache-2.0, MedTrace contributors), generalized from 8-bit 2-D images to
native-range integer volumes and made fully blind (secret-derived coordinates,
no sidecar metadata required for extraction).
"""

from c2pa_health_enterprise.watermark.fmt.cells import CellCapacityError, best_lattice
from c2pa_health_enterprise.watermark.fmt.crypto import derive_keys
from c2pa_health_enterprise.watermark.fmt.embed import (
    DEFAULT_ALPHA,
    WatermarkCapacityError,
    describe_capacity,
    embed_volume,
)
from c2pa_health_enterprise.watermark.fmt.extract import ExtractResult, extract_volume
from c2pa_health_enterprise.watermark.fmt.remove import RemoveResult, remove_volume

__all__ = [
    "DEFAULT_ALPHA",
    "CellCapacityError",
    "ExtractResult",
    "RemoveResult",
    "WatermarkCapacityError",
    "best_lattice",
    "derive_keys",
    "describe_capacity",
    "embed_volume",
    "extract_volume",
    "remove_volume",
]
