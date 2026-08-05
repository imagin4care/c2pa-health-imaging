"""Durable credentials: invisible watermarking paired with C2PA manifests."""

from c2pa_health_enterprise.watermark.durable import DurableCredentialService, ProtectedAsset
from c2pa_health_enterprise.watermark.lsb import (
    WatermarkCapacityError,
    embed_payload,
    extract_payload,
    extract_payload_any_orientation,
)
from c2pa_health_enterprise.watermark.repository import (
    CloudProvenanceRepository,
    LocalProvenanceRepository,
    ProvenanceRepository,
)

__all__ = [
    "CloudProvenanceRepository",
    "DurableCredentialService",
    "LocalProvenanceRepository",
    "ProtectedAsset",
    "ProvenanceRepository",
    "WatermarkCapacityError",
    "embed_payload",
    "extract_payload",
    "extract_payload_any_orientation",
]
