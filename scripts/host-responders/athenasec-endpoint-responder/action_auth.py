"""Signed, exact-action authorization for AthenaSec endpoint requests.

A valid signature proves possession of the signing key, NOT that AthenaSec's
policy or human approval was satisfied. Signing must be performed only by
the trusted backend after deterministic authorization.
"""
import hashlib
import hmac
import json
import re
import sqlite3
import time
from pathlib import Path

NONCE = re.compile(r"^[a-f0-9]{32,64}$")
MAX_LIFETIME = 120


def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def signature_for(payload, metadata, key):
    return hmac.new(
        key,
        canonical({
            "payload": payload,
            "metadata": metadata,
        }),
        hashlib.sha256,
    ).hexdigest()


def sign_action(payload, *, key, nonce, now=None):
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("Strong signing key required")

    if not isinstance(nonce, str) or not NONCE.fullmatch(nonce):
        raise ValueError("Invalid authorization nonce")

    now = int(time.time()) if now is None else now
    if type(now) is not int or now < 1:
        raise ValueError("Invalid signing time")

    metadata = {
        "issued_at": now,
        "expires_at": now + MAX_LIFETIME,
        "nonce": nonce,
    }

    result = dict(payload)
    result["authorization"] = {
        **metadata,
        "signature": signature_for(payload, metadata, key),
    }
    return result


def verify_action(
    document,
    *,
    key,
    expected_agent_id,
    replay_db,
    now=None,
):
    if not isinstance(document, dict):
        raise ValueError("Invalid action document")

    if not isinstance(key, bytes) or len(key) < 32:
        raise PermissionError("Authorization key unavailable")

    authorization = document.get("authorization")
    if not isinstance(authorization, dict):
        raise PermissionError("Missing action authorization")

    if set(authorization) != {
        "issued_at", "expires_at", "nonce", "signature"
    }:
        raise PermissionError("Invalid authorization fields")

    issued = authorization["issued_at"]
    expires = authorization["expires_at"]
    nonce = authorization["nonce"]
    supplied = authorization["signature"]

    if type(issued) is not int or type(expires) is not int:
        raise PermissionError("Invalid authorization lifetime")

    current = int(time.time()) if now is None else now
    if type(current) is not int:
        raise ValueError("Invalid verification clock")

    if (
        issued > current
        or expires <= current
        or expires <= issued
        or expires - issued > MAX_LIFETIME
    ):
        raise PermissionError("Expired or invalid authorization")

    if not isinstance(nonce, str) or not NONCE.fullmatch(nonce):
        raise PermissionError("Invalid authorization nonce")

    if not isinstance(supplied, str) or not re.fullmatch(
        r"[a-f0-9]{64}", supplied
    ):
        raise PermissionError("Invalid signature")

    payload = {
        key: value
        for key, value in document.items()
        if key != "authorization"
    }

    if (
        not isinstance(expected_agent_id, str)
        or payload.get("agent_id") != expected_agent_id
    ):
        raise PermissionError("Agent identity mismatch")

    metadata = {
        "issued_at": issued,
        "expires_at": expires,
        "nonce": nonce,
    }

    expected = signature_for(payload, metadata, key)

    if not hmac.compare_digest(supplied, expected):
        raise PermissionError("Action signature mismatch")

    path = Path(replay_db)
    if not path.parent.is_dir():
        raise PermissionError("Replay database directory unavailable")

    # Atomic unique-nonce reservation. Never trust a previously used nonce.
    with sqlite3.connect(str(path), timeout=5) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS used_action_nonces (
                nonce TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL
            )
        """)
        try:
            connection.execute(
                "INSERT INTO used_action_nonces (nonce, expires_at) "
                "VALUES (?, ?)",
                (nonce, expires),
            )
        except sqlite3.IntegrityError as exc:
            raise PermissionError(
                "Replayed action authorization"
            ) from exc

    return payload
