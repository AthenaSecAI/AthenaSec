"""Enrolled local account execution, state verification and scoped recovery."""

import json
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict

import enrolled_local_account as local
from enrolled_timed_actions import STATE, recovery_journal, recovery_ready
from enrolled_timed_recovery import recovery_lock

ACCOUNT_OPS = {
    "observe_account": {"account_id"},
    "lock_account": {"account_id", "duration_minutes"},
    "verify_account_locked": {"account_id"},
    "unlock_account": {"account_id"},
    "verify_account_unlocked": {"account_id"},
    "reset_password": {"account_id"},
    "finish_password_reset": {"account_id"},
    "verify_password_reset": {"account_id"},
}
SUSPEND_DAY = 1


def _scope(action):
    return {key: action[key] for key in ("agent_id", "asset_id", "investigation_id")}


def _context(action, config):
    profile = config.get("local_accounts")
    if not isinstance(profile, dict) or set(profile) != {"accounts", "allowed_operations"}:
        raise PermissionError("No local account provider is enrolled")
    values = profile["accounts"]
    if not isinstance(values, list) or len(values) > 128:
        raise ValueError("Invalid scoped account population")
    accounts = {entry["enrollment_id"]: local.AccountIdentity(**entry) for entry in values}
    account = accounts.get(action["target"]["account_id"])
    if (len(accounts) != len(values) or not all(operation in {"lock_account", "reset_password"}
                                                 for operation in profile["allowed_operations"])
            or account is None or account.uid not in config["allowed_uids"]
            or action["operation"] != "observe_account" and action["operation"] not in profile["allowed_operations"]):
        raise PermissionError("Account or operation outside this endpoint enrollment")
    return account, {"enrolled": accounts, "protected_uids": config["protected_uids"]}


def _account_restore(action, operation, journal):
    binding = journal.binding(action["action_id"], operation="lock_account", active_only=operation == "unlock_account")
    account = local.AccountIdentity(**binding["account"])
    if account.enrollment_id != action["target"]["account_id"] or any(
        binding[key] != value for key, value in _scope(action).items()
    ):
        raise PermissionError("Account recovery does not match the authorized action")
    scope = {"enrolled": {account.enrollment_id: account}, "protected_uids": set()}
    if operation == "unlock_account":
        current = local.observe_account_status(account, **scope)["expiry_day"]
        if current == binding["prior_expiry_day"]:
            return "RESTORE_UNVERIFIED"
        return local.set_account_expiry(account, **scope, from_day=SUSPEND_DAY, to_day=binding["prior_expiry_day"])
    if operation == "verify_account_unlocked" and journal.was_restored(
        action["action_id"], operation="lock_account", binding=binding,
    ):
        return "RESTORED_VERIFIED"
    expected = SUSPEND_DAY if operation == "verify_account_locked" else binding["prior_expiry_day"]
    if not local.verify_account_expiry(account, **scope, expected_day=expected):
        return "UNCONFIRMED"
    if operation == "verify_account_unlocked":
        journal.mark_restored(action["action_id"], operation="lock_account", binding=binding)
        return "RESTORED_VERIFIED"
    return "LOCKED_VERIFIED"


def _password(action, config, state, key, authorize):
    bound = {**_scope(action), "account_id": action["target"]["account_id"]}
    action_id = action["action_id"]
    operation = action["operation"]
    db_path = state / "credential-reissue.sqlite"
    with closing(sqlite3.connect(db_path, timeout=5)) as db:
        db.execute("CREATE TABLE IF NOT EXISTS credential_reissues "
                   "(action_id TEXT PRIMARY KEY, binding TEXT NOT NULL, proof TEXT NOT NULL)")
        if operation == "reset_password":
            account, scope = _context(action, config)
            binding = json.dumps({**bound, "account": asdict(account)}, sort_keys=True)

            def reserve(password, proof):
                authorize()
                with db:
                    db.execute("INSERT INTO credential_reissues VALUES (?, ?, ?)", (action_id, binding, proof))
                    return local.reserve_private_credential(state, action_id, password=password, proof=proof)

            return local.reset_credential(account, **scope, key=key, reserve=reserve)["status"]

        stored = db.execute("SELECT binding, proof FROM credential_reissues WHERE action_id=?", (action_id,)).fetchone()
        if stored is None:
            raise PermissionError("No durable local credential operation")
        binding, proof = json.loads(stored[0]), stored[1]
        if any(binding[key] != value for key, value in bound.items()):
            raise PermissionError("Credential verification does not match the original account action")
        account = local.AccountIdentity(**binding["account"])
        scope = {"enrolled": {account.enrollment_id: account}, "protected_uids": set()}
        if operation == "finish_password_reset":
            local.require_credential_change(account, **scope, key=key, proof=proof)
            return "ROTATED_UNVERIFIED"
        return "ROTATED_VERIFIED" if local.verify_credential_reset(account, **scope, key=key, proof=proof) else "UNCONFIRMED"


def dispatch_account(action, *, config, state, key, authorize):
    operation = action["operation"]
    result = {**_scope(action), "action_id": action["action_id"], "reversible":
              operation not in {"reset_password", "finish_password_reset", "verify_password_reset"}}
    if not result["reversible"]:
        return {**result, "status": _password(action, config, state, key, authorize)}
    if operation == "observe_account":
        account, scope = _context(action, config)
        status = local.observe_account_status(account, **scope)
        return {**result, "status": "OBSERVED", "account_id": account.enrollment_id, "account_name": account.name, "account_state": status}
    with recovery_lock(STATE / "operation.lock"):
        return {**result, "status": _account(action, config, authorize)}


def _account(action, config, authorize):
    operation = action["operation"]
    if operation not in {"observe_account", "lock_account"}:
        return _account_restore(action, operation, recovery_journal())
    account, scope = _context(action, config)
    status = local.observe_account_status(account, **scope)
    previous = status["expiry_day"]
    if not recovery_ready() or (previous is not None and previous <= int(time.time()) // 86400):
        raise PermissionError("Account is already expired or independent recovery is unavailable")
    journal = recovery_journal()
    authorize()
    journal.reserve(action_id=action["action_id"], operation=operation,
                    binding={**_scope(action), "account": asdict(account), "prior_expiry_day": previous},
                    duration_minutes=action["target"]["duration_minutes"])
    return local.set_account_expiry(account, **scope, from_day=previous, to_day=SUSPEND_DAY)
