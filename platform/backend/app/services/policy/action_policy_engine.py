import ipaddress
import os
from datetime import datetime
from uuid import (
    NAMESPACE_URL,
    uuid5,
)

from app.schemas import (
    ActionPolicyContent,
    ActionRiskAssessmentRecord,
    IncidentPolicyDecisionRecord,
    PolicyOutcome,
    ProposedActionRecord,
)


from app.services.policy.action_catalogue import (
    AGENT_ACTION_KEYS,
    AUTOMATIC_TIER2_ACTIONS,
    TIER2_CAPS,
    block_target_in_scope,
    is_blacklisted,
    target_is_protected,
    whitelist_entry,
)

SUPPORTED_ACTIONS = {
    "block_ip",
    "lock_account",
    "capture_telemetry",
    "isolate_host",
    "suspend_user_session",
    "kill_process",
    "quarantine_file",
    "reset_password",
}


MAX_AUTO_BLOCK_DURATION_MINUTES = 240  # legacy path without administrator policy
SCOPED_AUTO_BLOCK_MAX_MINUTES = 5
SCOPED_AUTO_BLOCK_MAX_ACTION_RISK = 24

AUTO_LOCK_MIN_RISK = 80
AUTO_LOCK_MAX_MINUTES = 60
AUTO_LOCK_PRIVILEGED_MIN_RISK = 90
AUTO_LOCK_PRIVILEGED_MAX_MINUTES = 30
AUTO_LOCK_PRIVILEGED_MIN_ALERTS = 2


def auto_account_lock_enabled() -> bool:
    return os.getenv("ATHENASEC_AUTO_ACCOUNT_LOCK_ENABLED", "").strip().lower() == "true"


def account_lock_never() -> set[str]:
    configured = os.getenv("ATHENASEC_ACCOUNT_LOCK_NEVER", "")
    return {"root", *(name.strip().lower() for name in configured.split(",") if name.strip())}


def _auto_account_lock_eligible(
    *,
    proposed_action: ProposedActionRecord,
    action_risk: ActionRiskAssessmentRecord,
    incident_risk: int | None,
    incident_classification: str | None,
    incident_alert_count: int | None,
) -> bool:
    duration = _duration_minutes(proposed_action)
    if (
        incident_classification != "privilege_misuse"
        or incident_risk is None
        or duration is None
        or proposed_action.target_type != "account"
        or set(proposed_action.parameters) != {"duration_minutes"}
        or not proposed_action.reversible
        or not action_risk.reversible
        or proposed_action.rollback_action_type != "unlock_account"
        or proposed_action.rollback_parameters != {}
        or action_risk.blast_radius != "single"
    ):
        return False
    if action_risk.privileged_target:
        return (
            incident_risk >= AUTO_LOCK_PRIVILEGED_MIN_RISK
            and duration <= AUTO_LOCK_PRIVILEGED_MAX_MINUTES
            and incident_alert_count is not None
            and incident_alert_count >= AUTO_LOCK_PRIVILEGED_MIN_ALERTS
        )
    return incident_risk >= AUTO_LOCK_MIN_RISK and duration <= AUTO_LOCK_MAX_MINUTES


def _decision_id(
    *,
    proposed_action_id: str,
    action_risk_id: str,
    policy_id: str,
) -> str:
    value = uuid5(
        NAMESPACE_URL,
        (
            "athenasec-action-policy:"
            f"{proposed_action_id}:"
            f"{action_risk_id}:"
            f"{policy_id}"
        ),
    )

    return (
        "PDEC-"
        f"{str(value).upper()}"
    )


def _decision(
    *,
    proposed_action: ProposedActionRecord,
    action_risk: ActionRiskAssessmentRecord,
    policy_id: str,
    outcome: PolicyOutcome,
    reason: str,
    decided_at: datetime,
) -> IncidentPolicyDecisionRecord:
    return IncidentPolicyDecisionRecord(
        decision_id=(
            _decision_id(
                proposed_action_id=(
                    proposed_action
                    .proposed_action_id
                ),
                action_risk_id=(
                    action_risk
                    .action_risk_id
                ),
                policy_id=policy_id,
            )
        ),
        incident_id=(
            proposed_action.incident_id
        ),
        proposed_action_id=(
            proposed_action
            .proposed_action_id
        ),
        policy_id=policy_id,
        outcome=outcome,
        reason=reason,
        decided_at=decided_at,
    )


def _duration_minutes(
    proposed_action: ProposedActionRecord,
) -> int | None:
    value = (
        proposed_action.parameters.get(
            "duration_minutes"
        )
    )

    if isinstance(
        value,
        bool,
    ):
        return None

    if not isinstance(
        value,
        int,
    ):
        return None

    if value < 1:
        return None

    return value


def evaluate_action_policy(
    *,
    proposed_action: ProposedActionRecord,
    action_risk: ActionRiskAssessmentRecord,
    decided_at: datetime,
    admin_policy: ActionPolicyContent | None = None,
    incident_risk: int | None = None,
    incident_classification: str | None = None,
    incident_alert_count: int | None = None,
) -> IncidentPolicyDecisionRecord:
    """Decide whether one proposed action may run, must wait for a person, or is denied.

    admin_policy is the administrator's whitelist and blacklist (action_policy_store).
    When given, it is checked first: blacklisted or unlisted actions are denied, and
    approval-mode actions always wait for a person. Automatic actions then go through
    the deterministic checks below. incident_risk is the investigation's risk score,
    compared with an approval action's minimum risk. incident_classification and
    incident_alert_count feed the automatic account-lock path, which is off unless
    ATHENASEC_AUTO_ACCOUNT_LOCK_ENABLED=true.
    """
    if (
        action_risk.proposed_action_id
        != proposed_action.proposed_action_id
    ):
        return _decision(
            proposed_action=proposed_action,
            action_risk=action_risk,
            policy_id=(
                "POL-ACTION-INTEGRITY-DENY"
            ),
            outcome="NOT_ALLOWED",
            reason=(
                "Action-risk assessment does "
                "not belong to the proposed "
                "action. Execution is denied."
            ),
            decided_at=decided_at,
        )

    if (
        proposed_action.action_type
        not in SUPPORTED_ACTIONS
    ):
        return _decision(
            proposed_action=proposed_action,
            action_risk=action_risk,
            policy_id=(
                "POL-ACTION-UNSUPPORTED"
            ),
            outcome="NOT_ALLOWED",
            reason=(
                "The proposed action type is "
                "not supported by AthenaSec."
            ),
            decided_at=decided_at,
        )

    if action_risk.protected_target:
        return _decision(
            proposed_action=proposed_action,
            action_risk=action_risk,
            policy_id=(
                "POL-ACTION-PROTECTED-TARGET"
            ),
            outcome="NOT_ALLOWED",
            reason=(
                "The proposed action targets "
                "a protected or allowlisted "
                "resource."
            ),
            decided_at=decided_at,
        )

    if (
        proposed_action.action_type == "lock_account"
        and auto_account_lock_enabled()
        and proposed_action.target.strip().lower() in account_lock_never()
    ):
        return _decision(
            proposed_action=proposed_action,
            action_risk=action_risk,
            policy_id="POL-ACCOUNT-LOCK-NEVER",
            outcome="NOT_ALLOWED",
            reason="The account is on the never-lock list.",
            decided_at=decided_at,
        )

    # Integrity gates must run BEFORE any administrator approval decision.
    # Approval never overrides malformed or overlong containment requests.
    if proposed_action.action_type in {"isolate_host", "suspend_user_session"}:
        duration = _duration_minutes(proposed_action)
        cap = 240 if proposed_action.action_type == "isolate_host" else 60
        if duration is None or duration > cap:
            return _decision(
                proposed_action=proposed_action,
                action_risk=action_risk,
                policy_id="POL-ACTION-INTEGRITY-DENY",
                outcome="NOT_ALLOWED",
                reason="Temporary containment requires a valid bounded duration.",
                decided_at=decided_at,
            )

    if admin_policy is not None:
        admin_decision = _apply_admin_policy(
            proposed_action=proposed_action,
            action_risk=action_risk,
            decided_at=decided_at,
            admin_policy=admin_policy,
            incident_risk=incident_risk,
        )

        if admin_decision is not None:
            return admin_decision

    if (
        proposed_action.action_type
        == "block_ip"
    ):
        duration = _duration_minutes(
            proposed_action
        )

        if duration is None:
            return _decision(
                proposed_action=(
                    proposed_action
                ),
                action_risk=action_risk,
                policy_id=(
                    "POL-ACTION-INTEGRITY-DENY"
                ),
                outcome="NOT_ALLOWED",
                reason=(
                    "Temporary block_ip actions "
                    "must contain a valid "
                    "duration."
                ),
                decided_at=decided_at,
            )

        if (
            duration
            > MAX_AUTO_BLOCK_DURATION_MINUTES
        ):
            return _decision(
                proposed_action=(
                    proposed_action
                ),
                action_risk=action_risk,
                policy_id=(
                    "POL-ACTION-HUMAN-APPROVAL"
                ),
                outcome=(
                    "APPROVAL_REQUIRED"
                ),
                reason=(
                    "The block duration exceeds "
                    "the automatic containment "
                    "duration limit."
                ),
                decided_at=decided_at,
            )

    if proposed_action.action_type in {
        "isolate_host", "suspend_user_session",
    }:
        duration = _duration_minutes(proposed_action)
        cap = 240 if proposed_action.action_type == "isolate_host" else 60
        if duration is None or duration > cap:
            return _decision(
                proposed_action=proposed_action,
                action_risk=action_risk,
                policy_id="POL-ACTION-INTEGRITY-DENY",
                outcome="NOT_ALLOWED",
                reason="Temporary containment requires a valid bounded duration.",
                decided_at=decided_at,
            )

    if proposed_action.action_type in {
        "isolate_host", "suspend_user_session", "kill_process",
        "quarantine_file", "reset_password",
    }:
        return _decision(
            proposed_action=proposed_action,
            action_risk=action_risk,
            policy_id="POL-ACTION-HUMAN-APPROVAL",
            outcome="APPROVAL_REQUIRED",
            reason="Sensitive action always requires exact-action human approval.",
            decided_at=decided_at,
        )

    if (
        proposed_action.action_type
        == "lock_account"
    ):
        if (
            admin_policy is not None
            and auto_account_lock_enabled()
            and _auto_account_lock_eligible(
                proposed_action=proposed_action,
                action_risk=action_risk,
                incident_risk=incident_risk,
                incident_classification=incident_classification,
                incident_alert_count=incident_alert_count,
            )
        ):
            return _decision(
                proposed_action=proposed_action,
                action_risk=action_risk,
                policy_id="POL-ACCOUNT-LOCK-AUTO",
                outcome="AUTO_ALLOWED",
                reason=(
                    "Privilege misuse with a high incident risk; a bounded, "
                    "reversible account lock is automatically authorized."
                ),
                decided_at=decided_at,
            )

        return _decision(
            proposed_action=proposed_action,
            action_risk=action_risk,
            policy_id=(
                "POL-ACTION-HUMAN-APPROVAL"
            ),
            outcome="APPROVAL_REQUIRED",
            reason=(
                "Account lock actions require "
                "explicit human approval."
            ),
            decided_at=decided_at,
        )

    high_impact = (
        action_risk.requires_approval
        or action_risk.score >= 50
        or action_risk.blast_radius
        in {
            "limited",
            "broad",
            "unknown",
        }
    )

    if high_impact:
        return _decision(
            proposed_action=proposed_action,
            action_risk=action_risk,
            policy_id=(
                "POL-ACTION-HUMAN-APPROVAL"
            ),
            outcome="APPROVAL_REQUIRED",
            reason=(
                "The deterministic Action Risk "
                "Engine classified this action "
                "as requiring human approval."
            ),
            decided_at=decided_at,
        )

    return _decision(
        proposed_action=proposed_action,
        action_risk=action_risk,
        policy_id="POL-ACTION-AUTO",
        outcome="AUTO_ALLOWED",
        reason=(
            "The action is bounded, supported, "
            "not protected, and below the "
            "human-approval action-risk "
            "threshold."
        ),
        decided_at=decided_at,
    )

def _apply_admin_policy(
    *,
    proposed_action: ProposedActionRecord,
    action_risk: ActionRiskAssessmentRecord,
    decided_at: datetime,
    admin_policy: ActionPolicyContent,
    incident_risk: int | None,
) -> IncidentPolicyDecisionRecord | None:
    """The administrator's policy. None means the action is whitelisted as automatic."""

    def decide(policy_id, outcome, reason):
        return _decision(
            proposed_action=proposed_action,
            action_risk=action_risk,
            policy_id=policy_id,
            outcome=outcome,
            reason=reason,
            decided_at=decided_at,
        )

    key = AGENT_ACTION_KEYS.get(proposed_action.action_type, proposed_action.action_type)
    duration = _duration_minutes(proposed_action)

    if proposed_action.action_type == "block_ip":
        try:
            address = ipaddress.ip_address(proposed_action.target)
            valid_address = "%" not in proposed_action.target and not getattr(address, "ipv4_mapped", None)
        except ValueError:
            valid_address = False
        if (
            not valid_address or proposed_action.target_type != "ip"
            or duration is None or duration > 1440
            or set(proposed_action.parameters) != {"duration_minutes"}
            or not proposed_action.reversible or not action_risk.reversible
            or proposed_action.rollback_action_type != "unblock_ip"
            or proposed_action.rollback_parameters != {}
        ):
            return decide(
                "POL-ACTION-INTEGRITY-DENY", "NOT_ALLOWED",
                "Temporary block_ip requires an exact IP and valid reversible containment contract.",
            )

    if is_blacklisted(admin_policy, key):
        return decide(
            "POL-ADMIN-BLACKLIST", "NOT_ALLOWED",
            f"{key} is on the administrator's blacklist. The agent may never use it.",
        )

    entry = whitelist_entry(admin_policy, key)

    if entry is None:
        return decide(
            "POL-ADMIN-NOT-WHITELISTED", "NOT_ALLOWED",
            f"{key} is not on the administrator's whitelist, so it is denied.",
        )

    if proposed_action.action_type == "block_ip" and target_is_protected(
        proposed_action.target, admin_policy.never_block
    ):
        return decide(
            "POL-ADMIN-PROTECTED-TARGET", "NOT_ALLOWED",
            f"{proposed_action.target} is on the administrator's never-block list.",
        )

    if proposed_action.action_type == "block_ip" and not block_target_in_scope(admin_policy, proposed_action.target):
        return decide(
            "POL-ADMIN-ENFORCEMENT-SCOPE", "NOT_ALLOWED",
            "The IP is outside the authorized enforcement scopes.",
        )

    if proposed_action.action_type == "isolate_host" and target_is_protected(
        proposed_action.target, admin_policy.never_isolate
    ):
        return decide(
            "POL-ADMIN-PROTECTED-TARGET", "NOT_ALLOWED",
            "Host is protected by the administrator's never-isolate list.",
        )

    limits = entry.limits

    if limits is not None and limits.max_minutes is not None and duration is not None and (
        duration > limits.max_minutes
    ):
        return decide(
            "POL-ADMIN-LIMIT", "NOT_ALLOWED",
            f"{duration} minutes is longer than the {limits.max_minutes} minutes the "
            f"administrator allows for {key}.",
        )

    cap = TIER2_CAPS.get(key)
    if cap is not None and (
        limits is None or limits.min_risk < cap.min_risk
        or (entry.mode != "approval" and key not in AUTOMATIC_TIER2_ACTIONS)
    ):
        return decide("POL-ADMIN-INVALID-LIMITS", "NOT_ALLOWED", "The action policy violates mandatory limits.")

    if cap is not None and incident_risk is None:
        return decide("POL-ADMIN-MISSING-RISK", "NOT_ALLOWED", "A verified incident risk is required for containment.")

    if limits is not None and incident_risk is not None and incident_risk < limits.min_risk:
        return decide(
            "POL-ADMIN-BELOW-MIN-RISK", "NOT_ALLOWED",
            f"Incident risk {incident_risk} is below the minimum risk of {limits.min_risk} the "
            f"administrator set for {key}.",
        )

    if entry.mode == "automatic":
        if key != "block_ip":
            return None
        if not admin_policy.authorized_block_targets:
            return decide("POL-ADMIN-ENFORCEMENT-SCOPE", "NOT_ALLOWED", "Automatic IP blocking requires explicit authorized enforcement scopes.")
        if limits.default_minutes is None or limits.default_minutes > SCOPED_AUTO_BLOCK_MAX_MINUTES:
            return decide("POL-ADMIN-INVALID-LIMITS", "NOT_ALLOWED", "Automatic IP blocking requires a bounded default duration.")
        if (
            duration <= SCOPED_AUTO_BLOCK_MAX_MINUTES
            and action_risk.score <= SCOPED_AUTO_BLOCK_MAX_ACTION_RISK
            and action_risk.blast_radius == "single"
            and not action_risk.requires_approval
        ):
            return decide("POL-ADMIN-BOUNDED-AUTO", "AUTO_ALLOWED", "Verified eligible short IP containment is automatically authorized within the published scope.")
        return decide("POL-ADMIN-APPROVAL-ESCALATION", "APPROVAL_REQUIRED", "The proposed block exceeds automatic safety limits and requires exact-action human approval.")

    return decide(
        "POL-ADMIN-APPROVAL", "APPROVAL_REQUIRED",
        f"The administrator's response policy requires a person to approve {key}.",
    )
