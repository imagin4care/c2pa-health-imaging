from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from c2pa_health_imaging.process_validation import validate_process_action

# IPTC digital source type vocabulary (used by C2PA for AI transparency marking).
DIGITAL_SOURCE_TYPE_PREFIX = "http://cv.iptc.org/newscodes/digitalsourcetype/"
DIGITAL_SOURCE_TYPES = frozenset(
    {
        "digitalCapture",
        "computationalCapture",
        "algorithmicallyEnhanced",
        "algorithmicMedia",
        "trainedAlgorithmicMedia",
        "compositeWithTrainedAlgorithmicMedia",
        "compositeCapture",
        "compositeSynthetic",
        "humanEdits",
        "minorHumanEdits",
        "screenCapture",
        "virtualRecording",
    }
)


def normalize_digital_source_type(value: str) -> str:
    """Expand an IPTC digital source type short name to its full URI."""
    if value.startswith(("http://", "https://")):
        return value
    if value in DIGITAL_SOURCE_TYPES:
        return DIGITAL_SOURCE_TYPE_PREFIX + value
    known = ", ".join(sorted(DIGITAL_SOURCE_TYPES))
    raise ValueError(f"Unknown digital source type {value!r}; expected a URI or one of: {known}")


@dataclass
class ProcessAction:
    """A single processing step in the provenance chain."""

    name: str
    software: str | None = None
    timestamp: str | None = None
    parameters: dict[str, Any] = field(default_factory=dict)
    source_type: str | None = None

    def __post_init__(self) -> None:
        if self.source_type is not None:
            self.source_type = normalize_digital_source_type(self.source_type)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None and v != {}}


@dataclass
class ProcessChain:
    """Ordered list of processing actions."""

    actions: list[ProcessAction] = field(default_factory=list)

    def append(self, action: ProcessAction) -> ProcessChain:
        return ProcessChain(actions=[*self.actions, action])

    def to_list(self) -> list[dict[str, Any]]:
        return [action.to_dict() for action in self.actions]

    @classmethod
    def from_list(cls, data: list[dict[str, Any]]) -> ProcessChain:
        actions = [
            ProcessAction(
                name=item["name"],
                software=item.get("software"),
                timestamp=item.get("timestamp"),
                parameters=item.get("parameters", {}),
                source_type=item.get("source_type"),
            )
            for item in data
        ]
        return cls(actions=actions)


def parse_process_arg(value: str) -> ProcessAction:
    """Parse CLI --process argument: name=...;software=...;source_type=...;param.key=..."""
    parts: dict[str, str] = {}
    for segment in value.split(";"):
        segment = segment.strip()
        if not segment or "=" not in segment:
            continue
        key, raw = segment.split("=", 1)
        parts[key.strip()] = raw.strip()

    if "name" not in parts:
        raise ValueError("process action requires name=...")

    parameters = {key[6:]: val for key, val in parts.items() if key.startswith("param.")}
    action = ProcessAction(
        name=parts["name"],
        software=parts.get("software"),
        timestamp=parts.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        parameters=parameters,
        source_type=parts.get("source_type"),
    )
    validate_process_action(action)
    return action
