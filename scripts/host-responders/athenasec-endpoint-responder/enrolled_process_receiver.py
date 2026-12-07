#!/usr/bin/env python3
"""Signed process-only Wazuh receiver for an explicitly enrolled Linux asset."""

import base64
import zlib
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import sys
import time
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

from action_auth import canonical, verify_action
from enrolled_account_actions import ACCOUNT_OPS, dispatch_account
from enrolled_collection import COLLECTION_OPS, dispatch_collection
from enrolled_file_actions import FILE_OPS, dispatch_file, validate_spool
from enrolled_timed_actions import TIMED_OPS, dispatch_timed
from enrolled_process import ProcessIdentity, observe, terminate, verify_terminated

CONFIG = Path("/etc/athenasec/secrets/endpoint/production-process.json")
KEY = CONFIG.with_suffix(".key")
STATE = Path("/var/lib/athenasec/endpoint/production-process")
OPERATION_FIELDS = {
    "observe_process": {"pid"},
    "kill_process": {"identity", "observed_at"},
    "verify_kill_process": {"identity"},
    **FILE_OPS,
    **TIMED_OPS,
    **ACCOUNT_OPS,
    **COLLECTION_OPS,
}


def private_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise PermissionError("Endpoint enrollment file is not private")
        content = stream.read(limit + 1)
        if not content or len(content) > limit:
            raise ValueError("Endpoint enrollment file size is invalid")
        return content


def enrollment(document, *, manager_local=False):
    required = {"agent_id", "asset_id", "machine_id_sha256", "allowed_uids", "protected_uids"}
    if not isinstance(document, dict) or not required <= set(document) <= required | {"file_spool", "host_isolation", "session_accounts", "local_accounts", "collection", "policy_authority_url", "operations", "manager_name", "policy_authority_ca"}:
        raise ValueError("Invalid endpoint process enrollment")
    for field in ("allowed_uids", "protected_uids"):
        uids = document[field]
        if not isinstance(uids, list) or len(uids) > 128 or not all(type(uid) is int and uid > 0 for uid in uids):
            raise ValueError("Invalid enrollment UID list")
    if not re.fullmatch(r"[0-9]{3,8}", document["agent_id"]) or (document["agent_id"] == "000") != manager_local:
        raise ValueError("Invalid endpoint agent enrollment")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", document["asset_id"]):
        raise ValueError("Invalid enrolled asset ID")
    machine = Path("/etc/machine-id").read_bytes().strip()
    if not re.fullmatch(rb"[a-f0-9]{32}", machine):
        raise PermissionError("Trustworthy local machine ID is unavailable")
    if hashlib.sha256(machine).hexdigest() != document["machine_id_sha256"]:
        raise PermissionError("Enrollment does not belong to this machine")
    if "operations" in document and (
        not isinstance(document["operations"], list) or not set(document["operations"]) <= OPERATION_FIELDS.keys()
    ):
        raise PermissionError("Unknown enrolled local operation")
    if manager_local:
        import pwd
        import socket
        forbidden = {"isolate_host", "restore_host", "verify_isolated_host", "verify_restored_host"}
        operations = document.get("operations")
        if (document.get("manager_name") != socket.gethostname() or not operations
                or set(operations).intersection(forbidden) or "host_isolation" in document):
            raise PermissionError("The manager enrollment must match this host and may not isolate it")
        if any(uid < 1000 or not pwd.getpwuid(uid).pw_name.startswith("athenasec-enrolled-")
               for uid in document["allowed_uids"]):
            raise PermissionError("Manager mutations require dedicated enrolled service identities")
    if "policy_authority_ca" in document:
        ca = Path(document["policy_authority_ca"])
        info = ca.lstat()
        if (not ca.is_absolute() or ca.is_symlink() or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o022 or not 0 < info.st_size <= 16384):
            raise PermissionError("The policy authority CA must be a protected public certificate")
    if "file_spool" in document:
        validate_spool(document["file_spool"])
    return document


def dispatch(envelope, *, config, key, state, confirm_policy=None):
    action = verify_action(envelope, key=key, expected_agent_id=config["agent_id"],
                           replay_db=state / "replay.sqlite")
    fields = {"version", "action_id", "agent_id", "asset_id", "investigation_id", "operation", "target"}
    policy_fields = {"policy_version", "decision_id", "approval_id"}
    if set(action) not in (fields, fields | policy_fields) or type(action["version"]) is not int or action["version"] != 2:
        raise PermissionError("Unsupported production process contract")
    if action["asset_id"] != config["asset_id"]:
        raise PermissionError("Enrolled asset mismatch")
    for field in ("action_id", "investigation_id"):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", action[field]):
            raise ValueError("Invalid case or operation identifier")
    operation = action["operation"]
    target = action["target"]
    if (operation not in OPERATION_FIELDS or not isinstance(target, dict)
            or set(target) != OPERATION_FIELDS[operation]):
        raise PermissionError("Unsupported operation or process target")
    primary = {"isolate_host", "lock_account", "reset_password", "suspend_user_session", "kill_process", "quarantine_file"}
    def require_current_policy():
        if confirm_policy is not None:
            if not policy_fields <= set(action) or type(action["policy_version"]) is not int:
                raise PermissionError("A current versioned mutation approval is required")
            if "policy_authority_ca" in config:
                confirm_policy(config.get("policy_authority_url"), envelope, key,
                               ca_file=config["policy_authority_ca"])
            else:
                confirm_policy(config.get("policy_authority_url"), envelope, key)

    if "operations" in config and operation not in config["operations"]:
        raise PermissionError("Operation is not enabled for this endpoint profile")
    if action["agent_id"] == "000" and operation in {"isolate_host", "restore_host", "verify_isolated_host", "verify_restored_host"}:
        raise PermissionError("Manager isolation is outside the supported contract")
    if operation not in primary and policy_fields.intersection(action):
        raise PermissionError("Unexpected mutation policy fields on a read or recovery")
    if operation in COLLECTION_OPS:
        return dispatch_collection(action, config=config)
    if operation in ACCOUNT_OPS:
        return dispatch_account(action, config=config, state=state, key=key, authorize=require_current_policy)
    if operation in TIMED_OPS:
        return dispatch_timed(action, config=config, authorize=require_current_policy)
    if operation in FILE_OPS:
        return dispatch_file(action, spool=config.get("file_spool"), state=state, authorize=require_current_policy)
    receipt = {field: action[field] for field in ("action_id", "asset_id", "agent_id", "investigation_id")}
    with closing(sqlite3.connect(state / "receipts.sqlite", timeout=5)) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS process_receipts (
            action_id TEXT PRIMARY KEY, binding TEXT NOT NULL, state TEXT NOT NULL,
            last_observation TEXT, updated_at INTEGER NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS process_observations (
            action_id TEXT PRIMARY KEY, binding TEXT NOT NULL, observed_at INTEGER NOT NULL
        )""")
        if operation == "observe_process":
            identity = observe(target["pid"])
        else:
            identity = ProcessIdentity(**target["identity"])
        binding = json.dumps({**receipt, "identity": asdict(identity)}, sort_keys=True)
        if operation == "observe_process":
            if (identity.uid not in config["allowed_uids"] or identity.uid in config["protected_uids"]
                    or identity.uid != identity.login_uid):
                raise PermissionError("Process outside collection scope")
            observed_at = int(time.time())
            with db:
                db.execute("""
                    INSERT INTO process_observations VALUES (?, ?, ?)
                    ON CONFLICT(action_id) DO UPDATE SET observed_at=excluded.observed_at
                    WHERE binding=excluded.binding
                    """, (action["action_id"], binding, observed_at))
                recorded = db.execute("SELECT binding FROM process_observations WHERE action_id=?",
                                      (action["action_id"],)).fetchone()
                if recorded != (binding,):
                    raise PermissionError("Process observation conflicts with the existing target binding")
            return {**receipt, "status": "OBSERVED", "identity": asdict(identity), "observed_at": observed_at}
        if operation == "verify_kill_process":
            result = db.execute("SELECT binding, state FROM process_receipts WHERE action_id=?",
                                (action["action_id"],)).fetchone()
            if result is None or result[0] != binding:
                raise PermissionError("Verification has no matching durable mutation attempt")
            observed = verify_terminated(identity)
            with db:
                db.execute("UPDATE process_receipts SET last_observation=?, updated_at=? WHERE action_id=?",
                           (observed, int(time.time()), action["action_id"]))
            return {**receipt, "status": observed, "execution_receipt": result[1], "reversible": False}
        if type(target["observed_at"]) is not int:
            raise ValueError("Invalid process evidence time")
        with db:
            trusted = db.execute("SELECT binding, observed_at FROM process_observations WHERE action_id=?",
                                 (action["action_id"],)).fetchone()
            if trusted != (binding, target["observed_at"]):
                raise PermissionError("No matching local process evidence")
            try:
                db.execute("INSERT INTO process_receipts VALUES (?, ?, 'ATTEMPT_RESERVED', NULL, ?)",
                           (action["action_id"], binding, int(time.time())))
            except sqlite3.IntegrityError as exc:
                raise PermissionError("Process mutation already attempted") from exc
        require_current_policy()
        terminate(identity, allowed_uids=config["allowed_uids"], protected_uids=config["protected_uids"],
                  observed_at=target["observed_at"])
        with db:
            db.execute("UPDATE process_receipts SET state='SIGNAL_SENT_UNVERIFIED', updated_at=? WHERE action_id=?",
                       (int(time.time()), action["action_id"]))
    return {**receipt, "status": "SIGNAL_SENT_UNVERIFIED", "reversible": False}



def signed_receipt(result, *, key, operation, nonce):
    """Authenticate endpoint evidence independently from action authorization."""
    body = {**result, "version": 1, "operation": operation, "request_nonce": nonce, "reported_at": int(time.time())}
    signature = hmac.digest(key, b"athenasec/endpoint-receipt/v1\x00" + canonical(body), "sha256").hex()
    return {**body, "signature": signature}


MAX_SIGNED_RECEIPT_BYTES = 16384


def receipt_wire_line(receipt):
    """Keep arbitrary signed evidence out of the indexer's typed JSON fields."""
    signed = canonical(receipt)
    if len(signed) > MAX_SIGNED_RECEIPT_BYTES:
        raise ValueError("Signed receipt exceeds the verifier's byte limit")
    route = {field: receipt[field] for field in ("action_id", "operation", "request_nonce", "signature")}
    encoded = base64.b64encode(zlib.compress(signed)).decode("ascii")
    line = canonical({**route, "athenasec_signed_receipt_wire": encoded}) + b"\n"
    if len(line) > MAX_SIGNED_RECEIPT_BYTES:
        raise ValueError("Encoded receipt exceeds the collector's byte limit")
    return line


def append_receipt(state, receipt):
    destination = state / "wazuh-process-receipts.jsonl"
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise PermissionError("Unsafe process evidence log")
        line = receipt_wire_line(receipt)
        if os.write(fd, line) != len(line):
            raise OSError("Short process receipt append")
        os.fsync(fd)
    finally:
        os.close(fd)

def main():
    os.umask(0o077)
    try:
        mode = STATE.lstat()
        if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o077:
            raise PermissionError("Unsafe endpoint receipt storage")
        raw = sys.stdin.buffer.readline(16385)
        if not raw or len(raw) > 16384:
            raise ValueError("Invalid message size")
        message = json.loads(raw)
        arguments = message["parameters"]["extra_args"]
        if message["version"] != 1 or message["command"] != "add" or len(arguments) != 1:
            raise ValueError("Invalid Wazuh active-response message")
        envelope = json.loads(base64.b64decode(arguments[0], altchars=b"-_", validate=True))
        key = private_file(KEY, 4096).strip()
        from policy_authority_client import confirm_current_policy
        result = dispatch(envelope, config=enrollment(json.loads(private_file(CONFIG, 8192))),
                          key=key, state=STATE, confirm_policy=confirm_current_policy)
        append_receipt(STATE, signed_receipt(result, key=key, operation=envelope["operation"],
                                             nonce=envelope["authorization"]["nonce"]))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "REJECTED_OR_UNCONFIRMED", "error": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
