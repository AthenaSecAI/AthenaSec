"""Sign one exact remote firewall mutation for an already authorized Cortex dispatch."""
import hashlib
import hmac
import json
import re
import secrets
import time
from pathlib import Path

import psycopg

from app.services.cortex.endpoint_authorized_dispatch import read_endpoint_signing_key


KEY_DIR = Path("/etc/athenasec/secrets/endpoint/firewall")


def published_firewall_version(database_url):
    if not database_url:
        raise PermissionError("A current published database policy is required")
    with psycopg.connect(database_url, connect_timeout=3, options="-c default_transaction_read_only=on") as db:
        row = db.execute("SELECT version FROM action_policy_versions ORDER BY version DESC LIMIT 1").fetchone()
    if row is None:
        raise PermissionError("A published firewall policy is required")
    return row[0]


def make_remote_grant(enforcement_id, operation, target, action_id, duration_minutes=None, *, current_policy=None):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", enforcement_id) or enforcement_id in {".", ".."}:
        raise ValueError("Invalid remote enforcement identity")
    if (operation not in {"block_ip", "unblock_ip"} or not isinstance(action_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_:-]{1,128}", action_id)):
        raise ValueError("A persisted action identity is required for remote mutation")
    cap = 5 if "/" in target else 1440
    if operation == "block_ip":
        if type(duration_minutes) is not int or not 1 <= duration_minutes <= cap:
            raise ValueError("Remote block requires an approved bounded duration")
    elif duration_minutes is not None:
        raise ValueError("Restoration does not accept a containment duration")
    key = read_endpoint_signing_key(str(KEY_DIR / f"{enforcement_id}.key"))
    issued = int(time.time())
    body = {
        "version": 1,
        "enforcement_id": enforcement_id,
        "operation": operation,
        "target": target,
        "action_id": action_id,
        "duration_minutes": duration_minutes,
        "issued_at": issued,
        "expires_at": issued + 60,
        "nonce": secrets.token_hex(16),
    }
    if current_policy is not None:
        body["version"] = 2
        body["policy_version"] = current_policy() if operation == "block_ip" else None
    message = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return {**body, "signature": hmac.new(key, message, hashlib.sha256).hexdigest()}
