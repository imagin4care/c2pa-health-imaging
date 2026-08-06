"""Audit-ready post-market surveillance reports for Notified Body reviews.

Aggregates C2PA telemetry into the evidence categories reviewers ask for:
record-keeping coverage (AI Act Art. 12), synthetic-content transparency
(Art. 50), post-market surveillance (Art. 72 / MDR Annex III), and human
oversight (Art. 14, via clinician intervention rates).
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from c2pa_health_enterprise.reporting.telemetry import TelemetryEvent


def build_surveillance_report(
    events: list[TelemetryEvent],
    *,
    organization: str,
    period: str,
) -> dict[str, Any]:
    """Aggregate telemetry into a deterministic report payload."""
    signs = [e for e in events if e.kind == "sign"]
    verifies = [e for e in events if e.kind == "verify"]

    status_counts = Counter(e.status or "unknown" for e in verifies)
    source_type_counts = Counter(e.source_type for e in events if e.source_type)
    device_counts = Counter(e.device_id for e in events if e.device_id)
    software_counts = Counter(e.software_agent for e in events if e.software_agent)

    overrides = [e for e in verifies if e.clinician_override is not None]
    override_rate = (
        sum(1 for e in overrides if e.clinician_override) / len(overrides) if overrides else None
    )

    ai_marked = sum(source_type_counts.values())
    integrity_failures = status_counts.get("invalid", 0) + status_counts.get("untrusted", 0)

    return {
        "organization": organization,
        "period": period,
        "totals": {
            "events": len(events),
            "signed": len(signs),
            "verified": len(verifies),
        },
        "verification_outcomes": dict(sorted(status_counts.items())),
        "integrity_failures": integrity_failures,
        "ai_transparency": {
            "ai_marked_events": ai_marked,
            "by_source_type": dict(sorted(source_type_counts.items())),
        },
        "human_oversight": {
            "events_with_oversight_data": len(overrides),
            "clinician_intervention_rate": override_rate,
        },
        "model_usage": dict(software_counts.most_common()),
        "device_activity": dict(device_counts.most_common()),
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render the report payload as an audit-ready Markdown document."""
    totals = report["totals"]
    ai = report["ai_transparency"]
    oversight = report["human_oversight"]

    lines = [
        f"# Post-Market Surveillance Report — {report['organization']}",
        "",
        f"**Reporting period:** {report['period']}",
        "",
        "## 1. Record-keeping coverage (AI Act Art. 12)",
        "",
        f"- Total provenance events ingested: **{totals['events']}**",
        f"- Assets signed: **{totals['signed']}**",
        f"- Verifications performed: **{totals['verified']}**",
        "",
        "## 2. Integrity and trust (MDR Annex III)",
        "",
    ]
    for status, count in report["verification_outcomes"].items():
        lines.append(f"- `{status}`: {count}")
    lines += [
        f"- Integrity/trust failures requiring investigation: **{report['integrity_failures']}**",
        "",
        "## 3. Synthetic-content transparency (AI Act Art. 50)",
        "",
        f"- Events carrying AI marking: **{ai['ai_marked_events']}**",
    ]
    for source_type, count in ai["by_source_type"].items():
        lines.append(f"- `{source_type}`: {count}")
    lines += [
        "",
        "## 4. Human oversight (AI Act Art. 14)",
        "",
        f"- Events with oversight data: **{oversight['events_with_oversight_data']}**",
    ]
    rate = oversight["clinician_intervention_rate"]
    lines.append(
        f"- Clinician intervention rate: **{rate:.1%}**" if rate is not None
        else "- Clinician intervention rate: not reported"
    )
    lines += ["", "## 5. Model usage", ""]
    for software, count in report["model_usage"].items():
        lines.append(f"- {software}: {count}")
    lines += ["", "## 6. Device activity", ""]
    for device, count in report["device_activity"].items():
        lines.append(f"- {device}: {count}")
    lines.append("")
    return "\n".join(lines)
