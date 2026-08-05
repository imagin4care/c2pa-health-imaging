"""Durable credential workflow: fingerprint -> sign -> recover.

Nothing is written into the pixels. The image's own invariant fingerprint,
keyed with the project secret, is the identifier under which the signed
manifest is archived. If a non-compliant viewer or PACS strips the ``.c2pa``
sidecar, the record is found again by recomputing the fingerprint — robust
to resampling, in-plane rotation/translation, and moderate cropping, and
failing closed under general affine distortion or the wrong secret.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pydicom
from c2pa_health_imaging.binding import VerificationResult
from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.c2pa_manifest.paths import manifest_path
from c2pa_health_imaging.dicom.signature import sign_file, verify_file
from c2pa_health_imaging.process_chain import ProcessChain

from c2pa_health_enterprise.fingerprint.descriptor import (
    FingerprintError,
    compute_fingerprint,
)
from c2pa_health_enterprise.fingerprint.keying import candidate_codes, derive_key
from c2pa_health_enterprise.fingerprint.repository import ProvenanceRepository

__all__ = ["DurableCredentialService", "ProtectedAsset"]


@dataclass(frozen=True)
class ProtectedAsset:
    """Result of protecting a DICOM file with fingerprint + detached manifest."""

    file_path: Path
    manifest_path: Path
    provenance_id: str


class DurableCredentialService:
    """Registers image fingerprints so provenance survives sidecar stripping.

    The project secret is what makes lookup keys uncomputable and unforgeable
    by anyone else; it must be held by the enterprise service, never shipped
    with the images. It must also be a high-entropy random value (32+ bytes
    from a CSPRNG) rather than a human-chosen passphrase, since a guessable
    secret is brute-forceable offline by anyone who holds an image.
    """

    def __init__(
        self,
        repository: ProvenanceRepository,
        *,
        project_secret: str,
        project_id: str,
    ) -> None:
        self._repository = repository
        self._project_secret = project_secret
        self._project_id = project_id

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
        """Sign the unmodified file and archive its manifest under the fingerprint key."""
        file_path = Path(file_path)
        target = Path(out_path) if out_path else file_path
        if target != file_path:
            shutil.copyfile(file_path, target)

        ds = pydicom.dcmread(str(target))
        fingerprint = compute_fingerprint(ds.pixel_array)
        provenance_id = derive_key(
            fingerprint.code,
            project_secret=self._project_secret,
            project_id=self._project_id,
        )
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

    def lookup_provenance_id(self, file_path: str | Path) -> str | None:
        """Resolve a DICOM file to its stored provenance id, or None."""
        found = self._lookup(pydicom.dcmread(str(file_path)).pixel_array)
        return found[0] if found is not None else None

    def recover_manifest(
        self,
        file_path: str | Path,
        out_manifest: str | Path,
    ) -> Path | None:
        """Restore a stripped sidecar manifest from the repository via the fingerprint."""
        found = self._lookup(pydicom.dcmread(str(file_path)).pixel_array)
        if found is None:
            return None
        out = Path(out_manifest)
        out.write_bytes(found[1])
        return out

    def verify_with_recovery(
        self,
        file_path: str | Path,
        *,
        trust_settings: Any = None,
    ) -> VerificationResult:
        """Verify a DICOM file, transparently recovering the manifest if stripped."""
        file_path = Path(file_path)
        sidecar = manifest_path(file_path)
        if not sidecar.exists():
            self.recover_manifest(file_path, sidecar)
        return verify_file(file_path, trust_settings=trust_settings)

    def _lookup(self, pixels: np.ndarray) -> tuple[str, bytes] | None:
        """Probe the repository over candidate codes; first hit wins."""
        try:
            fingerprint = compute_fingerprint(pixels)
        except FingerprintError:
            return None
        for code in candidate_codes(fingerprint):
            key = derive_key(
                code,
                project_secret=self._project_secret,
                project_id=self._project_id,
            )
            manifest_bytes = self._repository.fetch(key)
            if manifest_bytes is not None:
                return key, manifest_bytes
        return None
