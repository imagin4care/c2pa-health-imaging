import numpy as np

from c2pa_health_imaging.dicom.pixels import canonical_pixel_bytes, stored_pixel_hash
from tests.dicom.helpers import make_test_dataset


def test_canonical_pixel_bytes_matches_expected_little_endian_bytes():
    pixels = np.array(
        [
            [1, 2],
            [3, 4],
        ],
        dtype=np.uint16,
    )

    ds = make_test_dataset(pixels)

    assert canonical_pixel_bytes(ds) == pixels.astype("<u2").tobytes(order="C")


def test_stored_pixel_hash_is_stable_for_same_pixels():
    pixels = np.array(
        [
            [100, 200],
            [300, 400],
        ],
        dtype=np.uint16,
    )

    ds1 = make_test_dataset(pixels)
    ds2 = make_test_dataset(pixels.copy())

    assert stored_pixel_hash(ds1) == stored_pixel_hash(ds2)


def test_stored_pixel_hash_changes_when_shape_changes():
    pixels = np.array([1, 2, 3, 4], dtype=np.uint16)

    ds_2x2 = make_test_dataset(pixels.reshape(2, 2))
    ds_1x4 = make_test_dataset(pixels.reshape(1, 4))

    assert canonical_pixel_bytes(ds_2x2) == canonical_pixel_bytes(ds_1x4)
    assert stored_pixel_hash(ds_2x2) != stored_pixel_hash(ds_1x4)
