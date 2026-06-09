import numpy as np

from c2pa_health_imaging.dicom.pixels import stored_pixel_hash
from c2pa_health_imaging.dicom.profiles import geometry_profile_hash
from tests.dicom.helpers import make_test_dataset


def add_basic_geometry(ds):
    ds.PixelSpacing = ["0.5", "0.5"]
    ds.ImageOrientationPatient = ["1", "0", "0", "0", "1", "0"]
    ds.ImagePositionPatient = ["0", "0", "0"]
    ds.SliceThickness = "1"
    ds.FrameOfReferenceUID = "1.2.3.4.5"
    return ds


def test_geometry_profile_hash_is_stable_for_same_geometry():
    pixels = np.array(
        [
            [1, 2],
            [3, 4],
        ],
        dtype=np.uint16,
    )

    ds1 = add_basic_geometry(make_test_dataset(pixels))
    ds2 = add_basic_geometry(make_test_dataset(pixels.copy()))

    ds2.PixelSpacing = ["0.50", "0.500"]
    ds2.SliceThickness = "1.0"

    assert geometry_profile_hash(ds1) == geometry_profile_hash(ds2)


def test_geometry_profile_hash_changes_when_pixel_spacing_changes():
    pixels = np.array(
        [
            [1, 2],
            [3, 4],
        ],
        dtype=np.uint16,
    )

    original_ds = add_basic_geometry(make_test_dataset(pixels))
    changed_ds = add_basic_geometry(make_test_dataset(pixels.copy()))

    changed_ds.PixelSpacing = ["1.0", "1.0"]

    assert stored_pixel_hash(original_ds) == stored_pixel_hash(changed_ds)
    assert geometry_profile_hash(original_ds) != geometry_profile_hash(changed_ds)


def test_geometry_profile_hash_changes_when_orientation_changes():
    pixels = np.array(
        [
            [1, 2],
            [3, 4],
        ],
        dtype=np.uint16,
    )

    original_ds = add_basic_geometry(make_test_dataset(pixels))
    changed_ds = add_basic_geometry(make_test_dataset(pixels.copy()))

    changed_ds.ImageOrientationPatient = ["0", "1", "0", "1", "0", "0"]

    assert stored_pixel_hash(original_ds) == stored_pixel_hash(changed_ds)
    assert geometry_profile_hash(original_ds) != geometry_profile_hash(changed_ds)
