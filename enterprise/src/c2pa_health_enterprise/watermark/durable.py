"""Durable credential workflow: watermark -> sign -> recover.

Order matters: the watermark is embedded in the pixel data *before* signing, so
the signed binding hash covers the watermarked pixels. If a non-compliant viewer
or PACS later strips the ``.c2pa`` sidecar, the watermark still identifies the
provenance record, which is fetched back from the repository and verifies as if
the sidecar had never been lost.

The mark is a keyed Fourier-Mellin watermark (see :mod:`..fmt`): it lives in the
Fourier magnitude on a log-polar lattice, is readable only with the project
secret, and is authenticated by an HMAC so a scrubbed or forged mark fails closed
rather than resolving to some other record.

Requires uncompressed DICOM transfer syntaxes and clinical in-plane resolution
(256x256 or larger); :class:`~..fmt.WatermarkCapacityError` is raised for volumes
too small to carry an authenticated payload.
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

from c2pa_health_enterprise.watermark.fmt import (
    DEFAULT_ALPHA,
    WatermarkCapacityError,
    embed_volume,
    extract_volume,
    remove_volume,
)
from c2pa_health_enterprise.watermark.repository import ProvenanceRepository

__all__ = ["DurableCredentialService", "ProtectedAsset", "WatermarkCapacityError"]


@dataclass(frozen=True)
class ProtectedAsset:
    """Result of protecting a DICOM file with watermark + detached manifest."""

    file_path: Path
    manifest_path: Path
    provenance_id: str


class DurableCredentialService:
    """Embeds recoverable provenance credentials into DICOM pixel data.

    The project secret is what makes the mark unreadable and unforgeable by
    anyone else; it must be held by the enterprise service, never shipped with
    the images.
    """

    def __init__(
        self,
        repository: ProvenanceRepository,
        *,
        project_secret: str,
        project_id: str,
        alpha: float = DEFAULT_ALPHA,
    ) -> None:
        self._repository = repository
        self._project_secret = project_secret
        self._project_id = project_id
        self._alpha = alpha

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
        provenance_id = uuid.uuid4()

        ds = pydicom.dcmread(str(file_path))
        pixels = ds.pixel_array
        watermarked = embed_volume(
            pixels,
            provenance_id.bytes,
            project_secret=self._project_secret,
            project_id=self._project_id,
            alpha=self._alpha,
        )
        ds.PixelData = watermarked.astype(pixels.dtype).tobytes()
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
        self._repository.store(provenance_id.hex, manifest_path.read_bytes())
        return ProtectedAsset(
            file_path=target,
            manifest_path=manifest_path,
            provenance_id=provenance_id.hex,
        )

    def extract_provenance_id(self, file_path: str | Path) -> str | None:
        """Read the authenticated watermark from a DICOM file's pixel data."""
        ds = pydicom.dcmread(str(file_path))
        result = extract_volume(
            ds.pixel_array,
            project_secret=self._project_secret,
            project_id=self._project_id,
        )
        if not result.success or result.payload_body is None:
            return None
        return uuid.UUID(bytes=result.payload_body).hex

    def unprotect_dicom(
        self,
        file_path: str | Path,
        *,
        out_path: str | Path | None = None,
    ) -> str | None:
        """Strip the watermark from a DICOM file, returning the provenance id removed.

        For releasing a clean study, or re-marking a volume without stacking marks.
        Returns None when the file carries no watermark under this project secret;
        the file is left untouched in that case.
        """
        file_path = Path(file_path)
        ds = pydicom.dcmread(str(file_path))
        pixels = ds.pixel_array
        result = remove_volume(
            pixels,
            project_secret=self._project_secret,
            project_id=self._project_id,
            alpha=self._alpha,
        )
        if not result.success or result.volume is None:
            return None
        ds.PixelData = result.volume.astype(pixels.dtype).tobytes()
        ds.save_as(str(Path(out_path) if out_path else file_path), enforce_file_format=True)
        return uuid.UUID(bytes=result.payload_body).hex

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
