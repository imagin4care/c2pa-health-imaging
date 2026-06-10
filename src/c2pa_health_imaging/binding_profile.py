from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from pydicom.datadict import tag_for_keyword

# DICOM Image Pixel Module Type 1 + multi-frame rule.
MANDATORY_BINDING_KEYWORDS: tuple[str, ...] = (
    "BitsAllocated",
    "BitsStored",
    "Columns",
    "HighBit",
    "NumberOfFrames",
    "PhotometricInterpretation",
    "PixelRepresentation",
    "Rows",
    "SamplesPerPixel",
)

# Previous hardcoded list; used to verify artifacts signed before binding profiles.
LEGACY_DEFAULT_KEYWORDS: tuple[str, ...] = (
    "BitsAllocated",
    "BitsStored",
    "Columns",
    "FrameOfReferenceUID",
    "HighBit",
    "ImageOrientationPatient",
    "ImagePositionPatient",
    "ImagerPixelSpacing",
    "NumberOfFrames",
    "PixelRepresentation",
    "PixelSpacing",
    "RescaleIntercept",
    "RescaleSlope",
    "RescaleType",
    "Rows",
    "SliceThickness",
    "SpacingBetweenSlices",
)


class BindingProfileError(ValueError):
    """Raised when a binding profile is invalid."""


def _validate_keyword(keyword: str) -> str:
    if not keyword or not keyword.isidentifier():
        raise BindingProfileError(f"Invalid DICOM keyword: {keyword!r}")
    if tag_for_keyword(keyword) is None:
        raise BindingProfileError(f"Unknown DICOM keyword: {keyword}")
    return keyword


@dataclass(frozen=True)
class BindingProfile:
    """DICOM metadata keywords included in the binding hash."""

    additional_keywords: tuple[str, ...] = ()
    fixed_keywords: tuple[str, ...] | None = None

    def resolved_keywords(self) -> tuple[str, ...]:
        if self.fixed_keywords is not None:
            return self.fixed_keywords
        additional = self._validated_additional()
        return tuple(sorted(set(MANDATORY_BINDING_KEYWORDS) | set(additional)))

    def _validated_additional(self) -> tuple[str, ...]:
        validated: list[str] = []
        seen: set[str] = set()
        for keyword in self.additional_keywords:
            normalized = _validate_keyword(keyword)
            if normalized in MANDATORY_BINDING_KEYWORDS:
                raise BindingProfileError(
                    f"Keyword {normalized!r} is mandatory and cannot be listed "
                    "in additional_keywords"
                )
            if normalized in seen:
                continue
            seen.add(normalized)
            validated.append(normalized)
        return tuple(validated)

    @classmethod
    def from_keywords(cls, keywords: Iterable[str]) -> BindingProfile:
        keyword_list = [_validate_keyword(keyword) for keyword in keywords]
        return cls(fixed_keywords=tuple(sorted(set(keyword_list))))

    @classmethod
    def legacy_default(cls) -> BindingProfile:
        return cls(fixed_keywords=tuple(sorted(LEGACY_DEFAULT_KEYWORDS)))

    @classmethod
    def load_json(cls, path: str | Path) -> BindingProfile:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise BindingProfileError("Binding profile JSON must be an object")
        raw_additional = data.get("additional_keywords", [])
        if not isinstance(raw_additional, list):
            raise BindingProfileError("additional_keywords must be a list of strings")
        return cls(additional_keywords=tuple(str(item) for item in raw_additional))

    def with_additional_keywords(self, *keywords: str) -> BindingProfile:
        merged = self.additional_keywords + keywords
        return BindingProfile(additional_keywords=merged)
