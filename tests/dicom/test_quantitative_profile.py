import numpy as np

from c2pa_health_imaging.dicom.pixels import stored_pixel_hash
from c2pa_health_imaging.dicom.profiles import quantitative_profile_hash
from tests.dicom.helpers import make_test_dataset


def test_quantitative_profile_hash_is_stable_for_same_pixels_and_same_rescale_tags():
    pixels = np.array(
        [
            [1000, 1001],
            [1002, 1003],
        ],
        dtype=np.uint16,
    )

    ds1 = make_test_dataset(pixels)
    ds1.RescaleSlope = "1"
    ds1.RescaleIntercept = "-1024"
    ds1.RescaleType = "HU"

    ds2 = make_test_dataset(pixels.copy())
    ds2.RescaleSlope = "1.0"
    ds2.RescaleIntercept = "-1024.0"
    ds2.RescaleType = "HU"

    assert quantitative_profile_hash(ds1) == quantitative_profile_hash(ds2)


def test_quantitative_profile_hash_changes_when_rescale_intercept_changes():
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

    assert stored_pixel_hash(original_ds) == stored_pixel_hash(changed_ds)
    assert quantitative_profile_hash(original_ds) != quantitative_profile_hash(changed_ds)


def test_quantitative_profile_hash_changes_when_rescale_slope_changes():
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
    changed_ds.RescaleSlope = "2"
    changed_ds.RescaleIntercept = "-1024"
    changed_ds.RescaleType = "HU"

    assert stored_pixel_hash(original_ds) == stored_pixel_hash(changed_ds)
    assert quantitative_profile_hash(original_ds) != quantitative_profile_hash(changed_ds)


def test_quantitative_profile_hash_changes_when_pixel_representation_changes():
    pixels = np.array(
        [
            [1000, 1001],
            [1002, 1003],
        ],
        dtype=np.uint16,
    )

    unsigned_ds = make_test_dataset(pixels)
    signed_ds = make_test_dataset(pixels.copy())
    signed_ds.PixelRepresentation = 1

    assert stored_pixel_hash(unsigned_ds) != stored_pixel_hash(signed_ds)
    assert quantitative_profile_hash(unsigned_ds) != quantitative_profile_hash(signed_ds)
