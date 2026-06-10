import json

import pytest

from c2pa_health_imaging.binding_profile import (
    MANDATORY_BINDING_KEYWORDS,
    BindingProfile,
    BindingProfileError,
)


def test_resolved_keywords_always_include_mandatory():
    profile = BindingProfile()
    resolved = profile.resolved_keywords()

    assert set(MANDATORY_BINDING_KEYWORDS).issubset(resolved)


def test_resolved_keywords_include_additional_sorted():
    profile = BindingProfile(additional_keywords=("PixelSpacing", "RescaleSlope"))
    resolved = profile.resolved_keywords()

    assert resolved == tuple(sorted(set(MANDATORY_BINDING_KEYWORDS) | {"PixelSpacing", "RescaleSlope"}))


def test_unknown_keyword_raises():
    profile = BindingProfile(additional_keywords=("NotARealKeyword",))

    with pytest.raises(BindingProfileError, match="Unknown DICOM keyword"):
        profile.resolved_keywords()


def test_mandatory_keyword_in_additional_raises():
    profile = BindingProfile(additional_keywords=("Rows",))

    with pytest.raises(BindingProfileError, match="mandatory"):
        profile.resolved_keywords()


def test_from_keywords_validates_and_deduplicates():
    profile = BindingProfile.from_keywords(["Rows", "Columns", "Rows", "PixelSpacing"])
    assert profile.resolved_keywords() == ("Columns", "PixelSpacing", "Rows")


def test_from_keywords_rejects_unknown():
    with pytest.raises(BindingProfileError, match="Unknown DICOM keyword"):
        BindingProfile.from_keywords(["Rows", "NotARealKeyword"])


def test_legacy_default_matches_previous_keyword_set():
    profile = BindingProfile.legacy_default()
    resolved = set(profile.resolved_keywords())

    assert "PixelSpacing" in resolved
    assert "RescaleSlope" in resolved
    assert resolved == set(profile.fixed_keywords)


def test_load_json_round_trip(tmp_path):
    path = tmp_path / "profile.json"
    path.write_text(
        json.dumps({"additional_keywords": ["PixelSpacing", "RescaleIntercept"]}),
        encoding="utf-8",
    )

    profile = BindingProfile.load_json(path)
    assert profile.additional_keywords == ("PixelSpacing", "RescaleIntercept")


def test_with_additional_keywords_merges():
    profile = BindingProfile(additional_keywords=("PixelSpacing",))
    merged = profile.with_additional_keywords("RescaleSlope", "RescaleIntercept")

    assert merged.additional_keywords == ("PixelSpacing", "RescaleSlope", "RescaleIntercept")
