"""Policy-bound signing for AthenaSec endpoint response actions.

Not connected to production execution. All inputs are verified against
persisted AthenaSec records before issuing a signed action.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone

from app.services.approvals.action_approval import approval_matches_action

# (AthenaSec persisted target type, endpoint protocol target type)
ACTIONS = {
    "isolate_host": ("endpoint", "endpoint"),
    "suspend_user_session": ("account", "account"),
    "kill_process": ("other", "process"),
    "quarantine_file": ("other", "file"),
    "reset_password": ("account", "account"),
    "lock_account": ("account", "account"),
}

AGENT_ID = re.compile(r"^[0-9]{3,8}$")
ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def issue_endpoint_authorization(
    *,
    store,
    proposed_action_id,
    policy_decision_id,
    agent_id,
    signing_key,
    approval_id=None,
    response_mode="SHADOW",
    execution_enabled=False,
    target_protection_check=None,
    enrolled_local_account=False,
    manager_local=False,
    now=None,
):
    """Issue only for an exact, persisted, currently authorized action.

    The caller must be AthenaSec's trusted backend orchestration layer.
    This function does not dispatch or execute anything.
    """
    if (
        os.getenv("AUTONOMOUS_RESPONSE_ENABLED", "").lower() != "true"
        or not execution_enabled
        or response_mode not in {"SUPERVISED", "AUTONOMOUS"}
    ):
        raise PermissionError("Endpoint execution is disabled")

    if not isinstance(signing_key, bytes) or len(signing_key) < 32:
        raise PermissionError("Strong signing key required")

    if (
        not isinstance(agent_id, str)
        or not AGENT_ID.fullmatch(agent_id)
        or (agent_id == "000") != manager_local
    ):
        raise ValueError("Invalid endpoint agent ID")

    if target_protection_check is None:
        raise PermissionError("Target protection service unavailable")

    action = store.get_proposed_action(proposed_action_id)
    decision = store.get_policy_decision(policy_decision_id)

    if action is None or decision is None:
        raise PermissionError("Missing persisted authorization records")

    if (
        action.proposed_action_id != proposed_action_id
        or decision.decision_id != policy_decision_id
        or action.incident_id != decision.incident_id
        or decision.proposed_action_id != action.proposed_action_id
    ):
        raise PermissionError("Action and policy identity mismatch")

    if (
        action.action_type not in ACTIONS
        or action.target_type != ACTIONS[action.action_type][0]
        or not ACTION_ID.fullmatch(action.proposed_action_id)
    ):
        raise PermissionError("Unsupported endpoint action contract")

    if manager_local and action.action_type == "isolate_host":
        raise PermissionError("The manager host is critical infrastructure")

    if action.action_type == "lock_account" and not enrolled_local_account and (
        agent_id != "001" or os.getenv("ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED") != "true"
        or decision.outcome != "APPROVAL_REQUIRED"
    ):
        raise PermissionError("Account suspension requires an approved Agent 001 lab action")

    if decision.outcome == "NOT_ALLOWED":
        raise PermissionError("Policy explicitly denies action")

    timestamp = int(time.time()) if now is None else now
    if type(timestamp) is not int or timestamp < 1:
        raise ValueError("Invalid authorization time")

    current = datetime.fromtimestamp(timestamp, timezone.utc)

    if decision.outcome == "APPROVAL_REQUIRED":
        if not approval_id:
            raise PermissionError("Human approval required")

        approval = store.get_approval_request(approval_id)
        if (
            approval is None
            or approval.status != "APPROVED"
            or approval.approval_id != approval_id
            or approval.incident_id != action.incident_id
            or approval.policy_decision_id != decision.decision_id
            or not approval_matches_action(approval, action)
            or approval.decided_at is None
            or approval.decided_at > current
            or (approval.expires_at is not None and current >= approval.expires_at)
        ):
            raise PermissionError("Missing, invalid or expired exact-action approval")

    elif decision.outcome == "AUTO_ALLOWED":
        if approval_id is not None:
            raise PermissionError("Unexpected approval for automatic action")

    else:
        raise PermissionError("Invalid policy outcome")

    # Protection must be resolved by trusted backend code, not the AI model.
    try:
        protected = target_protection_check(
            target_type=action.target_type,
            target=action.target,
        )
    except Exception as exc:
        raise PermissionError("Target protection check failed") from exc

    if type(protected) is not bool or protected:
        raise PermissionError("Protected or unverified target")

    # These fields are the exact payload signed for the agent receiver.
    payload = {
        "version": 1,
        "action_id": action.proposed_action_id,
        "action": action.action_type,
        "agent_id": agent_id,
        "target_type": ACTIONS[action.action_type][1],
        "target": action.target,
        "parameters": action.parameters,
    }

    issued_at = timestamp
    metadata = {
        "issued_at": issued_at,
        "expires_at": issued_at + 120,
        "nonce": secrets.token_hex(16),
    }

    signature = hmac.new(
        signing_key,
        canonical({"payload": payload, "metadata": metadata}),
        hashlib.sha256,
    ).hexdigest()

    return {
        **payload,
        "authorization": {
            **metadata,
            "signature": signature,
        },
    }
