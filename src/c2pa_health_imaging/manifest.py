from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from c2pa_health_imaging.process_chain import ProcessChain

SPEC_VERSION = "1.0"

# How the manifest's ``timestamp`` should be interpreted.
#
# ``self_asserted`` (the fallback): the timestamp is the signer's local clock at
#   sign time. It is signed, but not independently verifiable.
# ``rfc3161``: the signer committed to attaching an RFC 3161 trusted-timestamp
#   token over the signature. The authoritative, independently verifiable time
#   comes from that token (stored alongside the signature), not from this field.
TIMESTAMP_KIND_SELF_ASSERTED = "self_asserted"
TIMESTAMP_KIND_RFC3161 = "rfc3161"
# Backwards-compatible default kind.
TIMESTAMP_KIND = TIMESTAMP_KIND_SELF_ASSERTED


@dataclass(frozen=True)
class Manifest:
    """Signed provenance claim for a health imaging file."""

    format: str
    binding_hash: str
    process_chain: ProcessChain
    signer_subject: str
    timestamp: str
    spec_version: str = SPEC_VERSION
    binding_keywords: list[str] | None = None
    timestamp_kind: str = TIMESTAMP_KIND_SELF_ASSERTED

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "spec_version": self.spec_version,
            "format": self.format,
            "binding_hash": self.binding_hash,
            "process_chain": self.process_chain.to_list(),
            "signer_subject": self.signer_subject,
            "timestamp": self.timestamp,
            "timestamp_kind": self.timestamp_kind,
        }
        if self.binding_keywords is not None:
            payload["binding_keywords"] = self.binding_keywords
        return payload

    def canonical_bytes(self) -> bytes:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Manifest:
        binding_keywords = data.get("binding_keywords")
        if binding_keywords is not None:
            binding_keywords = list(binding_keywords)
        return cls(
            format=data["format"],
            binding_hash=data["binding_hash"],
            process_chain=ProcessChain.from_list(data.get("process_chain", [])),
            signer_subject=data["signer_subject"],
            timestamp=data["timestamp"],
            spec_version=data.get("spec_version", SPEC_VERSION),
            binding_keywords=binding_keywords,
            timestamp_kind=data.get("timestamp_kind", TIMESTAMP_KIND_SELF_ASSERTED),
        )

    @classmethod
    def from_json(cls, raw: str | bytes) -> Manifest:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return cls.from_dict(json.loads(raw))


def build_manifest(
    *,
    file_format: str,
    binding_hash: str,
    process_chain: ProcessChain,
    signer_subject: str,
    timestamp: str | None = None,
    binding_keywords: list[str] | None = None,
    timestamp_kind: str = TIMESTAMP_KIND_SELF_ASSERTED,
) -> Manifest:
    return Manifest(
        format=file_format,
        binding_hash=binding_hash,
        process_chain=process_chain,
        signer_subject=signer_subject,
        timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
        binding_keywords=binding_keywords,
        timestamp_kind=timestamp_kind,
    )
