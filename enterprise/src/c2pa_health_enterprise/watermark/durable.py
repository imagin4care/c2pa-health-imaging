"""Durable credential workflow: watermark → sign → recover.

Order matters: the watermark is embedded in the pixel data *before* signing, so
the signed binding hash covers the watermarked pixels. If a non-compliant viewer
or PACS later strips the ``.c2pa`` sidecar, the watermark still identifies the
provenance record, which is fetched back from the repository and verifies as if
the sidecar had never been lost.

Requires uncompressed DICOM transfer syntaxes (the watermark lives in exact
pixel values; lossy recompression destroys it).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pydicom
from c2pa_health_imaging.binding import VerificationResult
from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.dicom.signature import sign_file, verify_file
from c2pa_health_imaging.process_chain import ProcessChain

from c2pa_health_enterprise.watermark.lsb import embed_payload, extract_payload
from c2pa_health_enterprise.watermark.repository import ProvenanceRepository


@dataclass(frozen=True)
class ProtectedAsset:
    """Result of protecting a DICOM file with watermark + detached manifest."""

    file_path: Path
    manifest_path: Path
    provenance_id: str


class DurableCredentialService:
    """Embeds recoverable provenance credentials into DICOM pixel data."""

    def __init__(self, repository: ProvenanceRepository) -> None:
        self._repository = repository

    def protect_dicom(
        self,
        file_path: str | Path,
        private_key: Any,
        cert: Any,
        *,
        cert_chain: list | None = None,
        process_chain: ProcessChain | None = None,
        binding_profile: BindingProfile | None = None,
        tsa_url: str | None = None,
        out_path: str | Path | None = None,
    ) -> ProtectedAsset:
        """Watermark the pixel data, sign the result, and archive the manifest."""
        file_path = Path(file_path)
        target = Path(out_path) if out_path else file_path
        provenance_id = uuid.uuid4().hex

        ds = pydicom.dcmread(str(file_path))
        watermarked = embed_payload(ds.pixel_array, bytes.fromhex(provenance_id))
        ds.PixelData = watermarked.astype(ds.pixel_array.dtype).tobytes()
        ds.save_as(str(target), enforce_file_format=True)

        manifest_path = sign_file(
            target,
            private_key,
            cert,
            process_chain,
            binding_profile,
            cert_chain=cert_chain,
            tsa_url=tsa_url,
        )
        self._repository.store(provenance_id, manifest_path.read_bytes())
        return ProtectedAsset(
            file_path=target,
            manifest_path=manifest_path,
            provenance_id=provenance_id,
        )

    def extract_provenance_id(self, file_path: str | Path) -> str | None:
        """Read the watermark from a DICOM file's pixel data."""
        ds = pydicom.dcmread(str(file_path))
        payload = extract_payload(ds.pixel_array)
        return payload.hex() if payload else None

    def recover_manifest(
        self,
        file_path: str | Path,
        out_manifest: str | Path,
    ) -> Path | None:
        """Restore a stripped sidecar manifest from the repository via the watermark."""
        provenance_id = self.extract_provenance_id(file_path)
        if provenance_id is None:
            return None
        manifest_bytes = self._repository.fetch(provenance_id)
        if manifest_bytes is None:
            return None
        out = Path(out_manifest)
        out.write_bytes(manifest_bytes)
        return out

    def verify_with_recovery(
        self,
        file_path: str | Path,
        *,
        trust_settings: Any = None,
    ) -> VerificationResult:
        """Verify a DICOM file, transparently recovering the manifest if stripped."""
        file_path = Path(file_path)
        sidecar = Path(str(file_path) + ".c2pa")
        if not sidecar.exists():
            self.recover_manifest(file_path, sidecar)
        return verify_file(file_path, trust_settings=trust_settings)
