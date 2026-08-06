"""Provenance repositories: durable storage for manifests keyed by fingerprint ID."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

import httpx


class ProvenanceRepository(Protocol):
    """Stores C2PA manifest bytes keyed by the fingerprint-derived provenance ID."""

    def store(self, provenance_id: str, manifest_bytes: bytes) -> None: ...

    def fetch(self, provenance_id: str) -> bytes | None: ...


class LocalProvenanceRepository:
    """Filesystem-backed repository (reference implementation / air-gapped sites)."""

    def __init__(self, root: str | Path) -> None:
        self._root = Path(root)
        self._root.mkdir(parents=True, exist_ok=True)

    def _path(self, provenance_id: str) -> Path:
        safe = "".join(c for c in provenance_id if c.isalnum() or c in "-_")
        if not safe or safe != provenance_id:
            raise ValueError(f"Invalid provenance id: {provenance_id!r}")
        return self._root / f"{safe}.c2pa"

    def store(self, provenance_id: str, manifest_bytes: bytes) -> None:
        self._path(provenance_id).write_bytes(manifest_bytes)

    def fetch(self, provenance_id: str) -> bytes | None:
        path = self._path(provenance_id)
        return path.read_bytes() if path.exists() else None


class CloudProvenanceRepository:
    """Client for the hosted provenance repository service."""

    def __init__(self, base_url: str, api_key: str, *, timeout: float = 30.0) -> None:
        self._client = httpx.Client(
            base_url=base_url,
            headers={"X-API-Key": api_key},
            timeout=timeout,
        )

    def store(self, provenance_id: str, manifest_bytes: bytes) -> None:
        response = self._client.put(
            f"/v1/provenance/{provenance_id}",
            content=manifest_bytes,
            headers={"Content-Type": "application/c2pa"},
        )
        response.raise_for_status()

    def fetch(self, provenance_id: str) -> bytes | None:
        response = self._client.get(f"/v1/provenance/{provenance_id}")
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.content

    def close(self) -> None:
        self._client.close()
