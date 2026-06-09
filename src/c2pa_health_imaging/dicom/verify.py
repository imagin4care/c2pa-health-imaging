from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

import pydicom

from c2pa_health_imaging.dicom.pixels import CannotDecodePixelData, stored_pixel_hash
from c2pa_health_imaging.dicom.profiles import quantitative_profile_hash


class VerificationStatus(str, Enum):
    VALID = "valid"
    INVALID = "invalid"
    CANNOT_VERIFY = "cannot_verify"


@dataclass(frozen=True)
class VerificationResult:
    """Result of verifying a C2PA Health Imaging Semantic Binding Profile hash."""

    binding_profile: str
    status: VerificationStatus
    expected_hash: str | None = None
    actual_hash: str | None = None
    error: str | None = None


def verify_stored_pixel_hash(
    ds: pydicom.Dataset,
    expected_hash: str,
) -> VerificationResult:
    """
    Verify the stored-pixel semantic binding profile.

    valid:
        decoded canonical pixel hash matches expected_hash

    invalid:
        decoded canonical pixel hash does not match expected_hash

    cannot_verify:
        pixel data could not be decoded
    """
    try:
        actual_hash = stored_pixel_hash(ds)
    except CannotDecodePixelData as exc:
        return VerificationResult(
            binding_profile="stored-pixel",
            status=VerificationStatus.CANNOT_VERIFY,
            expected_hash=expected_hash,
            actual_hash=None,
            error=str(exc),
        )

    if actual_hash == expected_hash:
        return VerificationResult(
            binding_profile="stored-pixel",
            status=VerificationStatus.VALID,
            expected_hash=expected_hash,
            actual_hash=actual_hash,
        )

    return VerificationResult(
        binding_profile="stored-pixel",
        status=VerificationStatus.INVALID,
        expected_hash=expected_hash,
        actual_hash=actual_hash,
    )


def verify_quantitative_hash(
    ds: pydicom.Dataset,
    expected_hash: str,
) -> VerificationResult:
    """
    Verify the quantitative semantic binding profile.

    valid:
        quantitative semantic binding profile hash matches expected_hash

    invalid:
        quantitative semantic binding profile hash does not match expected_hash

    cannot_verify:
        pixel data could not be decoded
    """
    try:
        actual_hash = quantitative_profile_hash(ds)
    except CannotDecodePixelData as exc:
        return VerificationResult(
            binding_profile="quantitative",
            status=VerificationStatus.CANNOT_VERIFY,
            expected_hash=expected_hash,
            actual_hash=None,
            error=str(exc),
        )

    if actual_hash == expected_hash:
        return VerificationResult(
            binding_profile="quantitative",
            status=VerificationStatus.VALID,
            expected_hash=expected_hash,
            actual_hash=actual_hash,
        )

    return VerificationResult(
        binding_profile="quantitative",
        status=VerificationStatus.INVALID,
        expected_hash=expected_hash,
        actual_hash=actual_hash,
    )
