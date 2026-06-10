import numpy as np

from c2pa_health_imaging.binding_profile import BindingProfile
from c2pa_health_imaging.dicom.loader import extract_metadata
from tests.dicom.helpers import make_test_dataset


def test_extract_metadata_respects_profile():
    pixels = np.array([[1, 2], [3, 4]], dtype=np.uint16)
    ds = make_test_dataset(pixels)

    mandatory_only = extract_metadata(ds, profile=BindingProfile())
    assert "PixelSpacing" not in mandatory_only
    assert "Rows" in mandatory_only

    with_spacing = extract_metadata(
        ds,
        profile=BindingProfile(additional_keywords=("PixelSpacing",)),
    )
    assert with_spacing["PixelSpacing"] == ["1", "1"]
