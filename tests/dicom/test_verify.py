import numpy as np
import pydicom

from c2pa_health_imaging.dicom.pixels import stored_pixel_hash
from c2pa_health_imaging.dicom.profiles import quantitative_profile_hash
from c2pa_health_imaging.dicom.verify import (
    VerificationStatus,
    verify_quantitative_hash,
    verify_stored_pixel_hash,
)
from tests.dicom.helpers import make_test_dataset


def test_verify_stored_pixel_hash_valid():
    pixels = np.array(
        [
            [1, 2],
            [3, 4],
        ],
        dtype=np.uint16,
    )

    ds = make_test_dataset(pixels)
    expected_hash = stored_pixel_hash(ds)

    result = verify_stored_pixel_hash(ds, expected_hash)

    assert result.binding_profile == "stored-pixel"
    assert result.status == VerificationStatus.VALID
    assert result.expected_hash == expected_hash
    assert result.actual_hash == expected_hash
    assert result.error is None


def test_verify_stored_pixel_hash_invalid_when_pixels_change():
    original_pixels = np.array(
        [
            [1, 2],
            [3, 4],
        ],
        dtype=np.uint16,
    )

    changed_pixels = np.array(
        [
            [1, 2],
            [3, 999],
        ],
        dtype=np.uint16,
    )

    original_ds = make_test_dataset(original_pixels)
    changed_ds = make_test_dataset(changed_pixels)

    expected_hash = stored_pixel_hash(original_ds)

    result = verify_stored_pixel_hash(changed_ds, expected_hash)

    assert result.binding_profile == "stored-pixel"
    assert result.status == VerificationStatus.INVALID
    assert result.expected_hash == expected_hash
    assert result.actual_hash != expected_hash
    assert result.error is None


def test_verify_stored_pixel_hash_cannot_verify_when_pixel_data_missing():
    ds = pydicom.Dataset()

    result = verify_stored_pixel_hash(ds, expected_hash="abc123")

    assert result.binding_profile == "stored-pixel"
    assert result.status == VerificationStatus.CANNOT_VERIFY
    assert result.expected_hash == "abc123"
    assert result.actual_hash is None
    assert result.error is not None


def test_verify_quantitative_hash_valid():
    pixels = np.array(
        [
            [1000, 1001],
            [1002, 1003],
        ],
        dtype=np.uint16,
    )

    ds = make_test_dataset(pixels)
    ds.RescaleSlope = "1"
    ds.RescaleIntercept = "-1024"
    ds.RescaleType = "HU"

    expected_hash = quantitative_profile_hash(ds)

    result = verify_quantitative_hash(ds, expected_hash)

    assert result.binding_profile == "quantitative"
    assert result.status == VerificationStatus.VALID
    assert result.expected_hash == expected_hash
    assert result.actual_hash == expected_hash
    assert result.error is None


def test_verify_quantitative_hash_invalid_when_rescale_intercept_changes():
    pixels = np.array(
        [
            [1000, 1001],
            [1002, 1003],
        ],
        dtype=np.uint16,
    )

    original_ds = make_test_dataset(pixels)
    original_ds.RescaleSlope = "1"
    original_ds.RescaleIntercept = "-1024"
    original_ds.RescaleType = "HU"

    changed_ds = make_test_dataset(pixels.copy())
    changed_ds.RescaleSlope = "1"
    changed_ds.RescaleIntercept = "-1000"
    changed_ds.RescaleType = "HU"

    expected_hash = quantitative_profile_hash(original_ds)

    result = verify_quantitative_hash(changed_ds, expected_hash)

    assert result.binding_profile == "quantitative"
    assert result.status == VerificationStatus.INVALID
    assert result.expected_hash == expected_hash
    assert result.actual_hash != expected_hash
    assert result.error is None


def test_verify_quantitative_hash_cannot_verify_when_pixel_data_missing():
    ds = pydicom.Dataset()

    result = verify_quantitative_hash(ds, expected_hash="abc123")

    assert result.binding_profile == "quantitative"
    assert result.status == VerificationStatus.CANNOT_VERIFY
    assert result.expected_hash == "abc123"
    assert result.actual_hash is None
    assert result.error is not None
