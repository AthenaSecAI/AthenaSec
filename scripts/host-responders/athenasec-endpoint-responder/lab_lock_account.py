"""Disable and restore logins for one explicitly approved disposable OS account."""
from datetime import date, timedelta
import json
import os
from pathlib import Path
import subprocess

from lab_reset_password import _config
from lab_suspend_user_session import _secure_regular

ALLOWLIST = Path("/etc/athenasec/secrets/endpoint/lab-account-lock-allowlist.json")
STORE = Path("/var/lib/athenasec/endpoint/lab-account-lock")
EPOCH = date(1970, 1, 1)
DISABLED_DATE = EPOCH + timedelta(days=1)


def _expiration(account):
    result = subprocess.run(["/usr/bin/getent", "shadow", account],
                            capture_output=True, text=True, check=True, timeout=5)
    fields = result.stdout.rstrip("\n").split(":")
    if len(fields) != 9 or fields[0] != account or fields[7] and not fields[7].isdecimal():
        raise RuntimeError("Unexpected account expiration record")
    return fields[7]


def _set_expiration(account, expiration):
    value = (EPOCH + timedelta(days=int(expiration))).isoformat() if expiration else "-1"
    subprocess.run(["/usr/bin/chage", "-E", value, account], capture_output=True, check=True, timeout=8)


def _authorized(action):
    account, action_id, state, _ = _config(
        action, allowlist=ALLOWLIST, store=STORE, operation="lock_account",
    )
    return account, action_id, state


def _record(account, action_id, state):
    _secure_regular(state)
    value = json.loads(state.read_text())
    if (not isinstance(value, dict) or set(value) != {"account", "action_id", "previous_expiration"}
            or value["account"] != account or value["action_id"] != action_id
            or not isinstance(value["previous_expiration"], str)
            or value["previous_expiration"] and not value["previous_expiration"].isdecimal()):
        raise PermissionError("Untrusted account recovery state")
    return value


def execute_lock_account(action):
    account, action_id, state = _authorized(action)
    previous = _expiration(account)
    if previous and EPOCH + timedelta(days=int(previous)) <= date.today():
        raise PermissionError("Account is already expired")
    descriptor = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump({"account": account, "action_id": action_id, "previous_expiration": previous}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(state.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    _set_expiration(account, str((DISABLED_DATE - EPOCH).days))
    return {"action_id": action_id, "agent_id": action["agent_id"], "operation": "lock_account",
            "status": "EXECUTED_UNVERIFIED"}


def verify_lock_account(action):
    account, action_id, state = _authorized(action)
    _record(account, action_id, state)
    return _expiration(account) == str((DISABLED_DATE - EPOCH).days)


def rollback_lock_account(action):
    account, action_id, state = _authorized(action)
    previous = _record(account, action_id, state)["previous_expiration"]
    if not verify_lock_account(action):
        raise PermissionError("Account expiration changed after isolation")
    _set_expiration(account, previous)
    if _expiration(account) != previous:
        raise RuntimeError("Account restoration not independently verified")
    return {"action_id": action_id, "operation": "lock_account", "status": "ROLLBACK_VERIFIED"}
