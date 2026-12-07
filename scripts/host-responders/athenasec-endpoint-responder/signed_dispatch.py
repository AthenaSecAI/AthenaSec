"""Signed endpoint dispatch, disabled unless explicitly configured.

A signature is required, but signing itself must be authorized by
AthenaSec's deterministic policy and persisted approval records.
"""
import base64
import hmac
import json
import re
import time
from dataclasses import dataclass

from action_auth import signature_for
from worker import validate

ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")
COMMAND = "!athenasec-endpoint.py"


@dataclass(frozen=True)
class SignedDispatchResult:
    agent_id: str
    action_id: str
    status: str


class SignedEndpointDispatcher:
    def __init__(self, transport, *, verification_key, enabled=False):
        if not isinstance(verification_key, bytes) or len(verification_key) < 32:
            raise ValueError("Strong verification key required")
        self.transport = transport
        self.key = verification_key
        self.enabled = enabled

    def dispatch(self, job, *, action_id, signed_document):
        if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
            raise ValueError("Invalid action identifier")

        validated = validate(job)

        if not isinstance(signed_document, dict):
            raise PermissionError("Signed authorization required")

        authorization = signed_document.get("authorization")
        if not isinstance(authorization, dict):
            raise PermissionError("Missing authorization")

        if set(authorization) != {
            "issued_at", "expires_at", "nonce", "signature"
        }:
            raise PermissionError("Invalid authorization")

        payload = {
            name: value for name, value in signed_document.items()
            if name != "authorization"
        }

        expected_payload = {
            "version": 1,
            "action_id": action_id,
            **validated,
        }

        if payload != expected_payload or set(payload) != set(expected_payload):
            raise PermissionError("Signed action does not match request")

        issued = authorization["issued_at"]
        expires = authorization["expires_at"]
        nonce = authorization["nonce"]
        supplied = authorization["signature"]
        now = int(time.time())

        if (
            type(issued) is not int
            or type(expires) is not int
            or issued > now
            or expires <= now
            or expires <= issued
            or expires - issued > 120
        ):
            raise PermissionError("Expired or invalid authorization")

        if (
            not isinstance(nonce, str)
            or not re.fullmatch(r"[a-f0-9]{32,64}", nonce)
            or not isinstance(supplied, str)
            or not re.fullmatch(r"[a-f0-9]{64}", supplied)
        ):
            raise PermissionError("Invalid authorization signature")

        metadata = {
            "issued_at": issued,
            "expires_at": expires,
            "nonce": nonce,
        }

        expected_signature = signature_for(payload, metadata, self.key)

        if not hmac.compare_digest(supplied, expected_signature):
            raise PermissionError("Authorization signature mismatch")

        if not self.enabled:
            raise RuntimeError("Signed endpoint dispatch is disabled")

        agent_id = payload["agent_id"]
        agent = self.transport.get_agent(agent_id)

        if agent.get("agent_id") != agent_id or agent.get("status") != "active":
            raise RuntimeError("Agent identity or status mismatch")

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
            headers={"Authorization": f"Bearer {self.transport.token}"},
            json={
                "command": COMMAND,
                "arguments": [encoded],
            },
        )
        response.raise_for_status()

        result = response.json()
        if not isinstance(result, dict) or result.get("error") != 0:
            raise RuntimeError("Wazuh rejected dispatch")

        data = result.get("data")
        if not isinstance(data, dict):
            raise RuntimeError("Invalid dispatch response")

        if data.get("total_affected_items") != 1:
            raise RuntimeError("Dispatch target count mismatch")

        items = data.get("affected_items")
        if (
            not isinstance(items, list)
            or len(items) != 1
            or not isinstance(items[0], dict)
            or items[0].get("id") != agent_id
        ):
            raise RuntimeError("Dispatch target identity unverified")

        return SignedDispatchResult(
            agent_id=agent_id,
            action_id=action_id,
            status="DISPATCHED_UNVERIFIED",
        )
