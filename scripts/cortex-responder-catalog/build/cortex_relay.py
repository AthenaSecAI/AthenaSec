"""Cortex -> Wazuh signed-envelope relay.

Never holds the endpoint signing key.
Dispatch acknowledgment is NOT endpoint execution verification.
"""
import base64
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from wazuh_transport import WazuhTransport
from worker import validate

ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")
HEX = re.compile(r"^[a-f0-9]{64}$")
NONCE = re.compile(r"^[a-f0-9]{32,64}$")


@dataclass(frozen=True)
class RelayResult:
    agent_id: str
    action_id: str
    status: str = "DISPATCHED_UNVERIFIED"


def read_token(path):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise PermissionError("Token must be a regular file")
    if info.st_mode & 0o077:
        raise PermissionError("Unsafe token permissions")
    if info.st_uid not in (0, os.geteuid()):
        raise PermissionError("Untrusted token owner")
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise PermissionError("Empty Wazuh API token")
    return token


class SignedEnvelopeRelay:
    def __init__(self, transport):
        self.transport = transport

    def dispatch(self, job, *, action_id, signed_document):
        validated = validate(job)

        if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
            raise ValueError("Invalid action ID")

        if not isinstance(signed_document, dict):
            raise PermissionError("Signed document required")

        payload = {
            key: value for key, value in signed_document.items()
            if key != "authorization"
        }

        expected = {
            "version": 1,
            "action_id": action_id,
            **validated,
        }

        if payload != expected:
            raise PermissionError("Action payload mismatch")

        auth = signed_document.get("authorization")
        if not isinstance(auth, dict) or set(auth) != {
            "issued_at", "expires_at", "nonce", "signature"
        }:
            raise PermissionError("Missing authorization")

        if (
            type(auth["issued_at"]) is not int
            or type(auth["expires_at"]) is not int
            or auth["expires_at"] <= auth["issued_at"]
            or auth["expires_at"] - auth["issued_at"] > 120
            or not isinstance(auth["nonce"], str)
            or not NONCE.fullmatch(auth["nonce"])
            or not isinstance(auth["signature"], str)
            or not HEX.fullmatch(auth["signature"])
        ):
            raise PermissionError("Malformed authorization")

        # The receiver, NOT Cortex, verifies the cryptographic signature.
        # This relay must never claim that a signature was verified.

        agent_id = validated["agent_id"]
        agent = self.transport.get_agent(agent_id)

        if agent["agent_id"] != agent_id or agent["status"] != "active":
            raise RuntimeError("Wazuh agent mismatch")

        encoded = base64.urlsafe_b64encode(
            json.dumps(
                signed_document,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii")

        response = self.transport.client.put(
            f"{self.transport.base_url}/active-response",
            params={"agents_list": agent_id},
            headers={
                "Authorization": f"Bearer {self.transport.token}"
            },
            json={
                "command": "!athenasec-endpoint.py",
                "arguments": [encoded],
            },
        )
        response.raise_for_status()

        result = response.json()
        if not isinstance(result, dict) or result.get("error") != 0:
            raise RuntimeError("Wazuh dispatch rejected")

        data = result.get("data")
        if not isinstance(data, dict):
            raise RuntimeError("Invalid Wazuh response")

        items = data.get("affected_items")
        if (
            data.get("total_affected_items") != 1
            or not isinstance(items, list)
            or len(items) != 1
            or not (
                items[0] == agent_id
                or (
                    isinstance(items[0], dict)
                    and items[0].get("id") == agent_id
                )
            )
        ):
            raise RuntimeError("Wazuh target not verified")

        return RelayResult(agent_id=agent_id, action_id=action_id)


def build_dispatcher():
    # Both flags are mandatory. Default: fail closed.
    if os.getenv("AUTONOMOUS_RESPONSE_ENABLED") != "true":
        return None
    if os.getenv("ATHENASEC_ENDPOINT_DISPATCH_ENABLED") != "true":
        return None

    url = os.getenv("ATHENASEC_ENDPOINT_WAZUH_URL")
    token_file = os.getenv("ATHENASEC_ENDPOINT_WAZUH_TOKEN_FILE")

    if not url or not token_file:
        raise RuntimeError("Endpoint relay configuration incomplete")

    transport = WazuhTransport(
        base_url=url,
        token=read_token(token_file),
    )
    return SignedEnvelopeRelay(transport)
