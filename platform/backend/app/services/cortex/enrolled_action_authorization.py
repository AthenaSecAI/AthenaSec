"""Authorization binding for enrolled exact endpoint operations."""

import hashlib
import hmac
import ipaddress
import secrets
import time

from app.services.cortex.endpoint_authorization import canonical, issue_endpoint_authorization
from app.services.policy.action_catalogue import is_blacklisted, target_is_protected, whitelist_entry

COLLECTION_FOR = {
    "isolate_host": "get_asset_context",
    "lock_account": "observe_account",
    "reset_password": "observe_account",
    "suspend_user_session": "observe_session",
    "quarantine_file": "observe_file",
}


def _authenticated_observation(receipt, *, key, action, origin, enrollment, nonce, current):
    if not isinstance(receipt, dict) or not isinstance(receipt.get("signature"), str):
        raise PermissionError("No authenticated endpoint observation is available")
    data = {field: value for field, value in receipt.items() if field != "signature"}
    expected = hmac.digest(key, b"athenasec/endpoint-receipt/v1\x00" + canonical(data), "sha256").hex()
    if not hmac.compare_digest(expected, receipt["signature"]):
        raise PermissionError("Endpoint receipt signature does not verify")
    if (type(data.get("version")) is not int or data["version"] != 1
            or data.get("operation") != COLLECTION_FOR[action.action_type]
            or data.get("status") != "OBSERVED" or data.get("agent_id") != enrollment["agent_id"]
            or data.get("asset_id") != enrollment["asset_id"] or data.get("request_nonce") != nonce
            or data.get("investigation_id") != action.investigation_id or data.get("action_id") != action.proposed_action_id
            or type(data.get("reported_at")) is not int or not 0 <= current - data["reported_at"] <= 120):
        raise PermissionError("Endpoint observation is stale or bound to another action")
    metadata = origin.metadata
    if (origin.source != "wazuh" or origin.incident_id != action.incident_id
            or metadata.get("agent_id") != enrollment["agent_id"] or metadata.get("agent_name") != enrollment["agent_name"]
            or metadata.get("event_hostname", enrollment["agent_name"]) != enrollment["agent_name"]
            or metadata.get("normalization_conflicts")):
        raise PermissionError("Wazuh origin is not bound to this enrolled asset")
    return data


ACCOUNT_LOCK_PREFLIGHT_NOTES = {
    "account_already_expired": "No lock was submitted because the enrolled account was already expired. Its existing recovery path is unchanged.",
    "account_expiry_unavailable": "No lock was submitted because the authenticated observation did not establish the account expiry state.",
}


class AccountLockPreflightRejected(PermissionError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(ACCOUNT_LOCK_PREFLIGHT_NOTES[reason])


def _derive_target(action, observation, enrollment, published, *, now=None):
    operation = action.action_type
    duration = action.parameters.get("duration_minutes")
    if operation == "isolate_host":
        addresses = observation.get("evidence", {}).get("addresses")
        if not isinstance(addresses, list) or not 1 <= len(addresses) <= 128:
            raise PermissionError("Endpoint interface identity is unavailable")
        verified = tuple(str(ipaddress.ip_address(value)) for value in addresses)
        if action.target not in {enrollment["asset_id"], enrollment["agent_name"]} or any(
            target_is_protected(value, published.never_isolate)
            for value in (enrollment["asset_id"], enrollment["agent_name"], *verified)
        ):
            raise PermissionError("Isolation target is protected or does not match the observed asset")
        return {"duration_minutes": duration}
    if operation in {"lock_account", "reset_password", "suspend_user_session"}:
        if observation.get("account_name") != action.target or not observation.get("account_id"):
            raise PermissionError("Approved account differs from the enrolled observation")
        if operation == "lock_account":
            state = observation.get("account_state")
            if not isinstance(state, dict) or "expiry_day" not in state:
                raise AccountLockPreflightRejected("account_expiry_unavailable")
            expiry_day = state["expiry_day"]
            if expiry_day is not None:
                if type(expiry_day) is not int:
                    raise AccountLockPreflightRejected("account_expiry_unavailable")
                current = int(time.time()) if now is None else now
                if expiry_day <= current // 86400:
                    raise AccountLockPreflightRejected("account_already_expired")
        result = {"account_id": observation["account_id"]}
        if operation in {"lock_account", "suspend_user_session"}:
            result["duration_minutes"] = duration
        if operation == "suspend_user_session":
            result["identity"] = observation["identity"]
        return result
    if observation["identity"].get("sha256") != action.target:
        raise PermissionError("Approved file digest differs from the exact observation")
    return {"identity": observation["identity"], "name": observation["name"]}


def issue_enrolled_action(
    *, store, action_id, decision_id, approval_id, enrollment, origin, policy, observation,
    observation_nonce, key, response_mode, execution_enabled, target_protection_check, now=None,
):
    """Sign only a currently approved mutation consistent with the stored proposal fingerprint."""
    if not isinstance(key, bytes) or len(key) < 32 or set(enrollment) != {"agent_id", "asset_id", "agent_name"}:
        raise PermissionError("Trusted endpoint enrollment and strong signing key are required")
    action = store.get_proposed_action(action_id)
    decision = store.get_policy_decision(decision_id)
    if (action is None or action.action_type not in COLLECTION_FOR or decision is None
            or decision.outcome != "APPROVAL_REQUIRED" or decision.action_policy_version != policy.version
            or not approval_id or not whitelist_entry(policy, action.action_type) or is_blacklisted(policy, action.action_type)):
        raise PermissionError("Current published policy requires an exact approved enrolled action")
    current = int(time.time()) if now is None else now
    observed = _authenticated_observation(observation, key=key, action=action, origin=origin,
                                         enrollment=enrollment, nonce=observation_nonce, current=current)
    target = _derive_target(action, observed, enrollment, policy, now=current)
    # Freeze the canonical asset/target/operation contract in the existing
    # action parameters covered by the persisted human approval fingerprint.
    digest = hashlib.sha256(canonical({"operation": action.action_type, "asset_id": enrollment["asset_id"],
                                      "target": target})).hexdigest()
    if action.parameters.get("enrolled_target_sha256") != digest:
        raise PermissionError("Approved action does not bind this enrolled target")
    issue_endpoint_authorization(store=store, proposed_action_id=action_id, policy_decision_id=decision_id,
                                 agent_id=enrollment["agent_id"], signing_key=key, approval_id=approval_id,
                                 response_mode=response_mode, execution_enabled=execution_enabled,
                                 target_protection_check=target_protection_check,
                                 enrolled_local_account=action.action_type == "lock_account", now=now,
                                 manager_local=enrollment["agent_id"] == "000"
                                 and origin.metadata.get("wazuh_manager_name") == enrollment["agent_name"])
    payload = {"version": 2, "action_id": action_id, "agent_id": enrollment["agent_id"],
               "asset_id": enrollment["asset_id"], "investigation_id": action.investigation_id,
               "operation": action.action_type, "target": target}
    metadata = {"issued_at": current, "expires_at": current + 60, "nonce": secrets.token_hex(16)}
    signature = hmac.digest(key, canonical({"payload": payload, "metadata": metadata}), "sha256").hex()
    return {**payload, "authorization": {**metadata, "signature": signature}}
