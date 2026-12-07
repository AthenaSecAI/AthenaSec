import re
from datetime import timedelta, timezone

from app.services.investigations.incident_correlator import authentication_attempt_summary


def summarize_detections(records):
    times = [record.observed_at.astimezone(timezone.utc) for record in records]
    first, last = (min(times), max(times)) if times else (None, None)

    def values(*keys):
        return sorted({
            str(value)
            for record in records
            for key in keys
            if isinstance((value := record.metadata.get(key)), (str, int)) and value
        })

    mitre_ids = sorted({
        item for record in records
        for item in (record.metadata.get("mitre_ids") or [])
        if isinstance(item, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", item)
    })
    # A bounded signature match removes repeated sensor representations of a
    # packet from the summary while leaving every source record intact.
    packet_count = 0
    packet_records = 0
    packet_anchors = {}
    for record in sorted(records, key=lambda row: (row.observed_at, row.alert_id)):
        packet = record.metadata.get("network_observation")
        if not packet:
            continue
        packet_records += 1
        signature = packet.get("packet_signature")
        if signature:
            host = record.metadata.get("event_hostname") or record.metadata.get("agent_name")
            signature = (record.metadata.get("agent_id"), str(host or "").casefold(), signature)
        previous = packet_anchors.get(signature) if signature else None
        if previous is None or record.observed_at - previous > timedelta(seconds=1):
            packet_count += 1
            if signature:
                packet_anchors[signature] = record.observed_at

    return {
        "logical_network_observation_count": packet_count,
        "related_detection_count": len(records),
        "stored_wazuh_detection_records": sum(record.source == "wazuh" for record in records),
        "stored_distinct_observations": len(records) - packet_records + packet_count,
        "detection_ids": [record.alert_id for record in records],
        "first_detected_at": first,
        "last_detected_at": last,
        "duration_seconds": (last - first).total_seconds() if first is not None else None,
        "source_ips": values("source_ip"),
        "target_assets": values("destination_ip", "event_hostname"),
        "agent_ids": values("agent_id"),
        "reporting_agent_names": values("agent_name"),
        "observed_hostnames": values("event_hostname"),
        "native_observed_hosts": values("observed_enforcement_host"),
        "target_accounts": values("target_user"),
        "source_accounts": values("source_user"),
        "wazuh_rule_ids": values("rule_id"),
        "mitre_ids": mitre_ids,
        "observed_commands": values("command"),
        "authentication_attempts": authentication_attempt_summary(records),
        "authentication_success_observed": True if any(
            "authentication_success" in (record.metadata.get("rule_groups") or [])
            for record in records
        ) else None,
    }
