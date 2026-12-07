from collections import defaultdict
from datetime import datetime, timezone

from app.schemas import AlertListEntry, AlertQueueEntry


UNDATED = datetime.min.replace(tzinfo=timezone.utc)


def incident_queue(entries: list[AlertListEntry], activity, query: str, *, exact_incident: str | None = None):
    groups = defaultdict(list)
    for entry in entries:
        key = ("incident", entry.incident_id) if entry.incident_id else ("alert", entry.alert_id)
        if exact_incident is None or entry.incident_id == exact_incident:
            groups[key].append(entry)

    for (_, key), group in groups.items():
        representative = max(group, key=lambda entry: (
            entry.status == "complete",
            entry.investigated_at or entry.observed_at or UNDATED,
            entry.alert_id,
        ))
        search_values = [key]
        for entry in group:
            search_values.extend((entry.alert_id, entry.investigation_id or "", entry.classification.replace("_", " "), entry.assigned_analyst or ""))
            search_values.extend(str(entry.alert_metadata.get(field) or "") for field in (
                "rule_description", "source_ip", "destination_ip", "agent_ip", "agent_name", "target_user",
            ))
        if exact_incident is None and query and not any(query in value.casefold() for value in search_values):
            continue

        first, last, count = activity.get(representative.incident_id, (None, None, None))
        yield AlertQueueEntry(
            **representative.model_dump(),
            first_detected_at=first or representative.observed_at,
            last_detected_at=last or representative.observed_at,
            detection_count=count,
        )
