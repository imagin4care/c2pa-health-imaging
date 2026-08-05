"""Durable credentials: keyed Fourier-Mellin watermarking paired with C2PA."""

from c2pa_health_enterprise.watermark.durable import DurableCredentialService, ProtectedAsset
from c2pa_health_enterprise.watermark.fmt import (
    DEFAULT_ALPHA,
    ExtractResult,
    WatermarkCapacityError,
    describe_capacity,
    embed_volume,
    extract_volume,
)
from c2pa_health_enterprise.watermark.repository import (
    CloudProvenanceRepository,
    LocalProvenanceRepository,
    ProvenanceRepository,
)

__all__ = [
    "DEFAULT_ALPHA",
    "CloudProvenanceRepository",
    "DurableCredentialService",
    "ExtractResult",
    "LocalProvenanceRepository",
    "ProtectedAsset",
    "ProvenanceRepository",
    "WatermarkCapacityError",
    "describe_capacity",
    "embed_volume",
    "extract_volume",
]
