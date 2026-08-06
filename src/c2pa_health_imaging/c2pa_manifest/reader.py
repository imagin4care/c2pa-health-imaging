from __future__ import annotations

import io
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from c2pa import Context, Reader, Settings

from c2pa_health_imaging.c2pa_anyfile import allow_any_mime
from c2pa_health_imaging.c2pa_manifest.paths import MANIFEST_STORE_MIME
from c2pa_health_imaging.manifest import HEALTH_BINDING_ASSERTION_LABEL, Manifest

# Hard-binding failure against the asset bytes (content integrity, not signer trust).
_ASSET_HARD_BINDING_FAILURE = "assertion.dataHash.mismatch"


@dataclass(frozen=True)
class C2paValidation:
    claim_signature_valid: bool
    health_manifest: Manifest | None
    # None when the Reader did not receive an asset stream (sidecar-only open).
    asset_hard_binding_valid: bool | None = None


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


def _failure_codes(validation_results: dict[str, Any] | None) -> set[str]:
    if not validation_results:
        return set()
    active = validation_results.get("activeManifest") or {}
    return {item.get("code") for item in (active.get("failure") or []) if item.get("code")}


def _claim_signature_valid(
    validation_results: dict[str, Any] | None,
    *,
    ignore_codes: frozenset[str] = frozenset(),
) -> bool:
    if not validation_results:
        return False
    active = validation_results.get("activeManifest") or {}
    # Any other failure invalidates the manifest: assertions are referenced from the
    # claim by hashed URI, so e.g. assertion.hashedURI.mismatch means a tampered
    # assertion even when the claim signature itself still validates.
    for failure in active.get("failure") or []:
        if failure.get("code") not in ignore_codes:
            return False
    successes = active.get("success") or []
    return any(item.get("code") == "claimSignature.validated" for item in successes)


def _validation_from_reader(reader: Reader, *, has_asset: bool) -> C2paValidation:
    store = json.loads(reader.json())
    results = reader.get_validation_results()
    # dataHash.mismatch is content integrity when an asset stream is present; ignore it
    # for the claim-signature/trust flag and expose it via asset_hard_binding_valid.
    # Sidecar-only opens also ignore it (Reader cannot recompute the hash).
    ignore = frozenset({_ASSET_HARD_BINDING_FAILURE})
    claim_ok = _claim_signature_valid(results, ignore_codes=ignore)
    asset_ok: bool | None
    if has_asset:
        asset_ok = _ASSET_HARD_BINDING_FAILURE not in _failure_codes(results)
    else:
        asset_ok = None
    return C2paValidation(
        claim_signature_valid=claim_ok,
        health_manifest=_extract_health_binding(store),
        asset_hard_binding_valid=asset_ok,
    )


def read_manifest_store(
    manifest_path_value: str | Path,
    *,
    trust_settings: Settings | None = None,
    asset_path: str | Path | None = None,
    asset_mime: str | None = None,
) -> C2paValidation:
    """Read and validate a detached C2PA manifest store.

    If ``asset_path`` and ``asset_mime`` are provided, the Reader validates the
    hard binding against the asset bytes (requires the any-file MIME shim for
    DICOM/NIfTI).
    """
    manifest_bytes = Path(manifest_path_value).read_bytes()
    ctx = Context(trust_settings) if trust_settings else Context()

    if asset_path is not None:
        if not asset_mime:
            raise ValueError("asset_mime is required when asset_path is provided")
        with (
            ctx,
            allow_any_mime(),
            Path(asset_path).open("rb") as asset_stream,
            Reader(asset_mime, asset_stream, manifest_bytes, context=ctx) as reader,
        ):
            return _validation_from_reader(reader, has_asset=True)

    with ctx, Reader(MANIFEST_STORE_MIME, io.BytesIO(manifest_bytes), context=ctx) as reader:
        return _validation_from_reader(reader, has_asset=False)


def inspect_manifest_store(manifest_path_value: str | Path) -> dict[str, Any] | None:
    health_manifest = read_manifest_store(manifest_path_value).health_manifest
    return health_manifest.to_dict() if health_manifest is not None else None
