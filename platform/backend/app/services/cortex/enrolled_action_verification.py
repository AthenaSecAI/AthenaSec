"""Validate separate signed endpoint effect observations before reporting verification."""

import hashlib
import hmac
import time

from app.services.cortex.endpoint_authorization import canonical

EXECUTION = {
    "isolate_host": ("ISOLATION_UNVERIFIED", "verify_isolated_host", "ISOLATED_VERIFIED"),
    "restore_host": ("RESTORATION_UNVERIFIED", "verify_restored_host", "RESTORED_VERIFIED"),
    "lock_account": ("EXPIRY_CHANGE_UNVERIFIED", "verify_account_locked", "LOCKED_VERIFIED"),
    "unlock_account": (("EXPIRY_CHANGE_UNVERIFIED", "RESTORE_UNVERIFIED"), "verify_account_unlocked", "RESTORED_VERIFIED"),
    "reset_password": ("ROTATED_UNVERIFIED", "verify_password_reset", "ROTATED_VERIFIED"),
    "finish_password_reset": ("ROTATED_UNVERIFIED", "verify_password_reset", "ROTATED_VERIFIED"),
    "suspend_user_session": ("SUSPEND_UNVERIFIED", "verify_suspended_session", "SUSPENDED_VERIFIED"),
    "resume_user_session": ("RESUME_UNVERIFIED", "verify_resumed_session", "RESUMED_VERIFIED"),
    "quarantine_file": ("QUARANTINE_UNVERIFIED", "verify_quarantine_file", "QUARANTINED"),
    "restore_file": ("RESTORE_UNVERIFIED", "verify_restored_file", "RESTORED"),
}


def _verify_receipt(receipt, *, identity, operation, nonce, metadata, key, now):
    if not isinstance(receipt, dict) or not isinstance(receipt.get("signature"), str):
        raise PermissionError("Endpoint receipt signature required")
    body = {field: value for field, value in receipt.items() if field != "signature"}
    expected = hmac.digest(key, b"athenasec/endpoint-receipt/v1\x00" + canonical(body), "sha256").hex()
    if not hmac.compare_digest(expected, receipt["signature"]):
        raise PermissionError("Endpoint effect receipt is unauthenticated")
    if (set(body) != set(identity) | {"operation", "request_nonce", "status", "reported_at", "reversible", "version"}
            or any(body[field] != value for field, value in identity.items())
            or metadata.get("agent_id") != identity["agent_id"] or metadata.get("normalization_conflicts")
            or type(body["version"]) is not int or body["version"] != 1
            or body["operation"] != operation or body["request_nonce"] != nonce
            or type(body["reported_at"]) is not int or not 0 <= now - body["reported_at"] <= 120):
        raise PermissionError("Endpoint effect receipt does not match the exact authorized request")
    return body


def verified_effect(
    *, operation, identity, execution, observation, execution_sensor, observation_sensor,
    execution_nonce, observation_nonce, key, now=None,
):
    """Return compact verified evidence from two distinct operation receipts."""
    if (operation not in EXECUTION or set(identity) != {"action_id", "agent_id", "asset_id", "investigation_id"}
            or not isinstance(key, bytes) or len(key) < 32 or execution_nonce == observation_nonce):
        raise PermissionError("Exact execution and separately authorized observation are required")
    current = int(time.time()) if now is None else now
    submitted, verification_operation, desired = EXECUTION[operation]
    expected_submission = submitted if isinstance(submitted, tuple) else (submitted,)
    invoke = _verify_receipt(execution, identity=identity, operation=operation, nonce=execution_nonce,
                             metadata=execution_sensor, key=key, now=current)
    observed = _verify_receipt(observation, identity=identity, operation=verification_operation,
                               nonce=observation_nonce, metadata=observation_sensor, key=key, now=current)
    reversible = operation not in {"reset_password", "finish_password_reset"}
    valid_state = observed["status"] == desired or (
        operation == "resume_user_session" and observed["status"] == "SESSION_ENDED"
    )
    if (invoke["status"] not in expected_submission or not valid_state
            or observed["reported_at"] < invoke["reported_at"] or invoke["reversible"] is not reversible
            or observed["reversible"] is not reversible):
        raise PermissionError("The independent evidence does not establish the authorized endpoint effect")
    digest = hashlib.sha256(canonical({"execution": execution, "observation": observation})).hexdigest()
    return {**identity, "status": "ENDPOINT_VERIFIED", "observed_state": observed["status"],
            "operation": operation, "reversible": reversible, "evidence_sha256": digest}
