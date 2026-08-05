"""Durable credentials: keyed robust fingerprints paired with C2PA manifests."""

from c2pa_health_enterprise.fingerprint.descriptor import (
    CODE_BITS,
    Fingerprint,
    FingerprintError,
    compute_fingerprint,
)
from c2pa_health_enterprise.fingerprint.durable import (
    DurableCredentialService,
    ProtectedAsset,
)
from c2pa_health_enterprise.fingerprint.keying import (
    MAX_PROBES,
    WEAK_BITS,
    candidate_codes,
    derive_key,
)
from c2pa_health_enterprise.fingerprint.repository import (
    CloudProvenanceRepository,
    LocalProvenanceRepository,
    ProvenanceRepository,
)

__all__ = [
    "CODE_BITS",
    "CloudProvenanceRepository",
    "DurableCredentialService",
    "Fingerprint",
    "FingerprintError",
    "LocalProvenanceRepository",
    "MAX_PROBES",
    "ProtectedAsset",
    "ProvenanceRepository",
    "WEAK_BITS",
    "candidate_codes",
    "compute_fingerprint",
    "derive_key",
]
