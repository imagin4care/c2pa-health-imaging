from __future__ import annotations

import io
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from c2pa import Context, Reader, Settings

from c2pa_health_imaging.c2pa_manifest.paths import MANIFEST_STORE_MIME
from c2pa_health_imaging.manifest import HEALTH_BINDING_ASSERTION_LABEL, Manifest


@dataclass(frozen=True)
class C2paValidation:
    claim_signature_valid: bool
    health_manifest: Manifest | None


def _iter_assertions(manifest: dict[str, Any]) -> tuple[dict[str, Any], list]:
    assertions = manifest.get("assertions") or []
    items = list(assertions.values()) if isinstance(assertions, dict) else list(assertions)
    return manifest.get("assertion_store") or {}, items


def _extract_health_binding(store: dict[str, Any]) -> Manifest | None:
    active_id = store.get("active_manifest")
    manifest = store.get("manifests", {}).get(active_id) if active_id else None
    if manifest is None:
        return None

    assertion_store, assertions = _iter_assertions(manifest)
    data = assertion_store.get(HEALTH_BINDING_ASSERTION_LABEL)
    if isinstance(data, dict):
        return Manifest.from_dict(data)

    for assertion in assertions:
        if isinstance(assertion, dict) and assertion.get("label") == HEALTH_BINDING_ASSERTION_LABEL:
            data = assertion.get("data")
            if isinstance(data, dict):
                return Manifest.from_dict(data)
    return None


# The SDK hard binding is computed over an internal signing carrier that is discarded
# (detached store, set_no_embed) and the Reader never sees the asset, so
# assertion.dataHash.mismatch is present on every manifest by construction and carries
# no signal; asset integrity is enforced by the health-binding hash instead.
_STRUCTURAL_FAILURE_CODES = frozenset({"assertion.dataHash.mismatch"})


def _claim_signature_valid(validation_results: dict[str, Any] | None) -> bool:
    if not validation_results:
        return False
    active = validation_results.get("activeManifest") or {}
    # Any other failure invalidates the manifest: assertions are referenced from the
    # claim by hashed URI, so e.g. assertion.hashedURI.mismatch means a tampered
    # assertion even when the claim signature itself still validates.
    for failure in active.get("failure") or []:
        if failure.get("code") not in _STRUCTURAL_FAILURE_CODES:
            return False
    successes = active.get("success") or []
    return any(item.get("code") == "claimSignature.validated" for item in successes)


def read_manifest_store(
    manifest_path_value: str | Path,
    *,
    trust_settings: Settings | None = None,
) -> C2paValidation:
    manifest_bytes = Path(manifest_path_value).read_bytes()
    ctx = Context(trust_settings) if trust_settings else Context()
    with ctx, Reader(MANIFEST_STORE_MIME, io.BytesIO(manifest_bytes), context=ctx) as reader:
        store = json.loads(reader.json())
        return C2paValidation(
            claim_signature_valid=_claim_signature_valid(reader.get_validation_results()),
            health_manifest=_extract_health_binding(store),
        )


def inspect_manifest_store(manifest_path_value: str | Path) -> dict[str, Any] | None:
    health_manifest = read_manifest_store(manifest_path_value).health_manifest
    return health_manifest.to_dict() if health_manifest is not None else None
