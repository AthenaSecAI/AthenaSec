import re
from datetime import datetime, timezone

from app.graph.state import (
    InvestigationState,
)
from app.schemas import (
    EvidenceRecord,
)


_OFFSET_HEADER = re.compile(r"(?m)^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(?:Z|[+-][0-9]{2}:?[0-9]{2}))(?=[ \t])")


def utc_log_headers(text: str) -> str:
    """Normalize clock notation in analysis copies of timestamped log lines."""
    def convert(match):
        try:
            return datetime.fromisoformat(match[0]).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            return match[0]

    return _OFFSET_HEADER.sub(convert, text)


def normalize_alert(
    state: InvestigationState,
) -> InvestigationState:
    alert = state["alert"]

    normalized_event = " ".join(
        alert.event_text.split()
    )

    initial_evidence = EvidenceRecord(
        evidence_id="E001",
        source="alert",
        evidence_type="alert",
        content=" ".join(utc_log_headers(alert.event_text).split()) if alert.source == "wazuh" else normalized_event,
    )

    linked = sorted(
        (record for record in state.get("correlated_evidence", []) if record.alert_id != alert.alert_id),
        key=lambda record: (record.observed_at, record.alert_id),
    )[-8:]
    correlated = [
        EvidenceRecord(
            evidence_id=f"E{index:03d}", source="wazuh", evidence_type="related_security_events",
            content=(f"{record.alert_id} observed at {record.observed_at.astimezone(timezone.utc).isoformat()} (UTC). "
                     f"{' '.join(utc_log_headers(record.event_text).split())[:800]}"),
        )
        for index, record in enumerate(linked, start=2)
    ]
    if (count := state.get("correlation_delivery_count")) is not None:
        correlated.append(EvidenceRecord(
            evidence_id=f"E{len(correlated) + 2:03d}", source="wazuh",
            evidence_type="related_security_events",
            content=f"{count} distinct Wazuh detections in this incident. This is not a count of authentication attempts.",
        ))
    return {
        "normalized_event": (
            normalized_event
        ),
        "evidence_records": [
            initial_evidence,
            *correlated,
        ],
        "investigation_iteration": 0,
        "status": "normalized",
    }