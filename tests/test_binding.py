import numpy as np

from c2pa_health_imaging.binding import binding_hash


def test_binding_hash_stable_for_metadata_key_order():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    meta_a = {"RescaleSlope": "1", "RescaleIntercept": "-1024", "PixelSpacing": ["0.5", "0.5"]}
    meta_b = {"PixelSpacing": ["0.5", "0.5"], "RescaleIntercept": "-1024", "RescaleSlope": "1"}

    assert binding_hash(pixels, meta_a) == binding_hash(pixels, meta_b)


def test_binding_hash_changes_when_pixels_change():
    pixels_a = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    pixels_b = np.array([[1, 2], [3, 999]], dtype=np.uint16)
    meta = {"RescaleSlope": "1"}

    assert binding_hash(pixels_a, meta) != binding_hash(pixels_b, meta)


def test_binding_hash_changes_when_metadata_changes():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    meta_a = {"RescaleSlope": "1", "RescaleIntercept": "-1024"}
    meta_b = {"RescaleSlope": "1", "RescaleIntercept": "-1000"}

    assert binding_hash(pixels, meta_a) != binding_hash(pixels, meta_b)
