from __future__ import annotations

from pathlib import Path

from c2pa_health_enterprise.reporting import (
    TelemetryEvent,
    TelemetryLog,
    build_surveillance_report,
    render_markdown,
)

AI_URI = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"


def _sample_events() -> list[TelemetryEvent]:
    return [
        TelemetryEvent(kind="sign", timestamp="2026-08-01T10:00:00Z", device_id="ct-01"),
        TelemetryEvent(
            kind="verify",
            timestamp="2026-08-01T11:00:00Z",
            device_id="ct-01",
            software_agent="recon-model-v2",
            status="valid",
            source_type=AI_URI,
            clinician_override=False,
        ),
        TelemetryEvent(
            kind="verify",
            timestamp="2026-08-02T09:30:00Z",
            device_id="mri-02",
            status="invalid",
            clinician_override=True,
        ),
        TelemetryEvent(kind="verify", timestamp="2026-08-02T09:45:00Z", status="valid"),
    ]


def test_report_aggregates_telemetry():
    report = build_surveillance_report(
        _sample_events(), organization="Imagin4Care", period="2026-08"
    )
    assert report["totals"] == {"events": 4, "signed": 1, "verified": 3}
    assert report["verification_outcomes"] == {"invalid": 1, "valid": 2}
    assert report["integrity_failures"] == 1
    assert report["ai_transparency"]["ai_marked_events"] == 1
    assert report["ai_transparency"]["by_source_type"] == {AI_URI: 1}
    assert report["human_oversight"]["events_with_oversight_data"] == 2
    assert report["human_oversight"]["clinician_intervention_rate"] == 0.5
    assert report["model_usage"] == {"recon-model-v2": 1}


def test_markdown_rendering_contains_regulatory_sections():
    report = build_surveillance_report(
        _sample_events(), organization="Imagin4Care", period="2026-08"
    )
    text = render_markdown(report)
    assert "Post-Market Surveillance Report" in text
    assert "Art. 12" in text
    assert "Art. 50" in text
    assert "Art. 14" in text
    assert "50.0%" in text


def test_telemetry_jsonl_round_trip(tmp_path: Path):
    log = TelemetryLog(_sample_events())
    path = tmp_path / "telemetry.jsonl"
    log.save_jsonl(path)
    restored = TelemetryLog.load_jsonl(path)
    assert restored.events == log.events
