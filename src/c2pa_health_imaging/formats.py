from __future__ import annotations

from enum import Enum
from pathlib import Path


class FileFormat(str, Enum):
    DICOM = "dicom"
    NIFTI = "nifti"
    UNKNOWN = "unknown"


def detect_format(path: str | Path) -> FileFormat:
    path = Path(path)
    name = path.name.lower()
    if name.endswith(".nii") or name.endswith(".nii.gz"):
        return FileFormat.NIFTI

    with path.open("rb") as handle:
        data = handle.read(132)
    if len(data) >= 132 and data[128:132] == b"DICM":
        return FileFormat.DICOM
    # Try pydicom without preamble for some DICOM files
    if path.suffix.lower() in {".dcm", ""}:
        return FileFormat.DICOM
    return FileFormat.UNKNOWN
