from __future__ import annotations

from typing import Any

from c2pa_health_imaging import __version__
from c2pa_health_imaging.manifest import HEALTH_BINDING_ASSERTION_LABEL, Manifest
from c2pa_health_imaging.process_chain import ProcessAction, ProcessChain

_PROCESS_ACTION_MAP = {
    "created": "c2pa.created",
    "opened": "c2pa.opened",
    "edited": "c2pa.edited",
    "published": "c2pa.published",
    "placed": "c2pa.placed",
    "transcoded": "c2pa.transcoded",
}

_ANCHOR_ACTIONS = {"c2pa.created", "c2pa.opened"}


def _process_action_to_c2pa(action: ProcessAction) -> dict[str, Any]:
    entry: dict[str, Any] = {"action": _PROCESS_ACTION_MAP.get(action.name.lower(), action.name)}
    if action.software:
        entry["softwareAgent"] = action.software
    if action.timestamp:
        entry["when"] = action.timestamp
    if action.source_type:
        entry["digitalSourceType"] = action.source_type
    if action.parameters:
        entry["parameters"] = action.parameters
    return entry


def build_c2pa_actions(process_chain: ProcessChain) -> list[dict[str, Any]]:
    actions = [_process_action_to_c2pa(action) for action in process_chain.actions]
    if not actions:
        return [{"action": "c2pa.created"}]
    # Detached health-imaging manifests use c2pa.created as the anchor action: a leading
    # c2pa.opened would require ingredient parameters that this profile does not emit.
    if actions[0]["action"] not in _ANCHOR_ACTIONS:
        actions.insert(0, {"action": "c2pa.created"})
    elif actions[0]["action"] == "c2pa.opened":
        actions[0]["action"] = "c2pa.created"
    return actions


def build_manifest_definition(manifest: Manifest) -> dict[str, Any]:
    return {
        "claim_generator_info": [{"name": "c2pa-health-imaging", "version": __version__}],
        "title": f"Health imaging provenance ({manifest.format})",
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {"actions": build_c2pa_actions(manifest.process_chain)},
            },
            {
                "label": HEALTH_BINDING_ASSERTION_LABEL,
                "data": manifest.to_dict(),
            },
        ],
    }
