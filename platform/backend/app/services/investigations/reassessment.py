from app.services.investigations.incident_correlator import authentication_attempt_summary, is_authentication_success


MATERIAL_NEW_AUTHENTICATION_FAILURES = 10


def material_change(anchor, current, records, *, previous=None):
    """Return the recorded change that warrants another investigation."""
    metadata = current.metadata
    baseline = anchor.metadata
    current_prediction = metadata.get("event_ml_prediction") or {}
    baseline_prediction = baseline.get("event_ml_prediction") or {}
    if (
        baseline_prediction.get("classification") == "unknown"
        and current_prediction.get("classification") == "brute_force"
    ):
        return "A provisional SSH stream progressed to a brute-force prediction"
    level, previous_level = metadata.get("rule_level"), baseline.get("rule_level")
    if type(level) is int and type(previous_level) is int and level > previous_level:
        return "Higher Wazuh rule level"

    if previous is not None and previous.evidence_alert_ids is not None:
        baseline_ids = set(previous.evidence_alert_ids)
    else:
        baseline_ids = {
            record.alert_id for record in records
            if record.alert_id != current.alert_id and record.observed_at <= anchor.observed_at
            and (
                previous is None or previous.completed_at is None or record.recorded_at is None
                or record.recorded_at <= previous.completed_at
            )
        }
        baseline_ids.add(anchor.alert_id)
    newer = [record for record in records if record.alert_id not in baseline_ids]
    older = [record for record in records if record.alert_id in baseline_ids]
    if any(is_authentication_success(record.metadata) for record in newer) and not any(
        is_authentication_success(record.metadata) for record in older
    ):
        return "A matching successful SSH authentication was recorded"
    account = metadata.get("target_user")
    known_accounts = {record.metadata.get("target_user") for record in older}
    if account and account not in known_accounts:
        return "New affected account"

    attempts = authentication_attempt_summary(newer)
    if attempts and attempts["confirmed_individual_events"] >= MATERIAL_NEW_AUTHENTICATION_FAILURES:
        return "At least ten additional independently recorded authentication failures"
    return None

