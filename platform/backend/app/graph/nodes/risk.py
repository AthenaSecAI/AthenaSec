from app.graph.state import InvestigationState
from app.schemas import RiskContext
from app.services.risk.risk_engine import calculate_risk


def build_risk_context(
    state: InvestigationState,
) -> RiskContext:
    alert = state["alert"]

    metadata = alert.metadata

    def value(key, default):
        # Wazuh alerts store missing facts as None (a sudo alert has no
        # failure count), so a None value falls back to the default too.
        found = metadata.get(key)
        return default if found is None else found

    # Validate the original alert metadata before incorporating evidence.
    # Invalid or negative counts must still fail closed.
    base = RiskContext(
        failed_attempts=value("failed_attempts", 0),
        privileged_target=value("privileged_target", False),
        successful_authentication=metadata.get("successful_authentication"),
        privilege_change_observed=value("privilege_change_observed", False),
        policy_violation_observed=value("policy_violation_observed", False),
        asset_criticality=value("asset_criticality", "medium"),
    )

    analysis = state.get("analysis")
    if (
        alert.source != "wazuh"
        or analysis is None
        or analysis.classification != "brute_force"
    ):
        return base

    source_ip = str(metadata.get("source_ip") or "")
    if not source_ip:
        return base

    observed_ids = set()
    privileged_observed = False

    for record in state.get("evidence_records", []):
        if (
            record.source != "wazuh"
            or record.evidence_type != "authentication_history"
        ):
            continue

        fields = {}
        for part in record.content.split("; "):
            if "=" in part:
                key, val = part.split("=", 1)
                fields[key] = val

        if fields.get("source_ip") != source_ip:
            continue

        groups = set(fields.get("rule_groups", "").split(","))
        if not groups.intersection({
            "authentication_failed",
            "authentication_failures",
        }):
            continue

        event_id = fields.get("wazuh_alert_id")
        if not event_id:
            continue

        observed_ids.add(event_id)

        if fields.get("target_user", "").strip().lower() in {
            "root", "administrator", "admin"
        }:
            privileged_observed = True

    return RiskContext(
        **{
            **base.model_dump(),
            "failed_attempts": max(
                base.failed_attempts,
                len(observed_ids),
            ),
            "privileged_target": (
                base.privileged_target or privileged_observed
            ),
        }
    )


def calculate_investigation_risk(
    state: InvestigationState,
) -> InvestigationState:
    risk_context = build_risk_context(
        state
    )

    risk_assessment = calculate_risk(
        state["analysis"],
        risk_context,
    )

    return {
        "risk_context": risk_context,
        "risk_assessment": risk_assessment,
        "status": "risk_scored",
    }