"""Telemetry ingestion from deployed signing/verification endpoints."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from c2pa_health_imaging.binding import VerificationResult


@dataclass(frozen=True)
class TelemetryEvent:
    """One signing or verification event reported by a deployed endpoint."""

    kind: str  # "sign" | "verify"
    timestamp: str
    device_id: str | None = None
    software_agent: str | None = None
    status: str | None = None  # verification status or "signed"
    source_type: str | None = None  # IPTC digitalSourceType of the primary action
    clinician_override: bool | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None and v != {}}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TelemetryEvent:
        return cls(
            kind=data["kind"],
            timestamp=data["timestamp"],
            device_id=data.get("device_id"),
            software_agent=data.get("software_agent"),
            status=data.get("status"),
            source_type=data.get("source_type"),
            clinician_override=data.get("clinician_override"),
            detail=data.get("detail", {}),
        )


def event_from_verification(
    result: VerificationResult,
    *,
    device_id: str | None = None,
    clinician_override: bool | None = None,
    timestamp: str | None = None,
) -> TelemetryEvent:
    """Build a telemetry event from an open-core verification result."""
    actions = result.process_chain or []
    software = next((a.get("software") for a in actions if a.get("software")), None)
    source_type = next((a.get("source_type") for a in actions if a.get("source_type")), None)
    return TelemetryEvent(
        kind="verify",
        timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
        device_id=device_id,
        software_agent=software,
        status=result.status.value,
        source_type=source_type,
        clinician_override=clinician_override,
    )


class TelemetryLog:
    """Append-only JSONL log of telemetry events."""

    def __init__(self, events: list[TelemetryEvent] | None = None) -> None:
        self.events: list[TelemetryEvent] = list(events or [])

    def append(self, event: TelemetryEvent) -> None:
        self.events.append(event)

    def save_jsonl(self, path: str | Path) -> None:
        lines = [json.dumps(event.to_dict(), sort_keys=True) for event in self.events]
        Path(path).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    @classmethod
    def load_jsonl(cls, path: str | Path) -> TelemetryLog:
        events = [
            TelemetryEvent.from_dict(json.loads(line))
            for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return cls(events)
