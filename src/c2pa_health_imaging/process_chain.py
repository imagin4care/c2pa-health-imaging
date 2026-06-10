from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from c2pa_health_imaging.process_validation import validate_process_action


@dataclass
class ProcessAction:
    """A single processing step in the provenance chain."""

    name: str
    software: str | None = None
    timestamp: str | None = None
    parameters: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None and v != {}}


@dataclass
class ProcessChain:
    """Ordered list of processing actions."""

    actions: list[ProcessAction] = field(default_factory=list)

    def append(self, action: ProcessAction) -> ProcessChain:
        return ProcessChain(actions=[*self.actions, action])

    def extend(self, actions: list[ProcessAction]) -> ProcessChain:
        return ProcessChain(actions=[*self.actions, *actions])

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
            )
            for item in data
        ]
        return cls(actions=actions)


def parse_process_arg(value: str) -> ProcessAction:
    """Parse CLI --process argument: name=...;software=...;param.key=..."""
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
    )
    validate_process_action(action)
    return action
