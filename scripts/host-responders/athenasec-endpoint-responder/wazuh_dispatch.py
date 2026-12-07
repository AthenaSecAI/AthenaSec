"""Wazuh 4.x endpoint dispatch. Never treat dispatch as execution proof."""

import base64
import json
import re
from dataclasses import dataclass

from worker import validate
from wazuh_transport import WazuhTransport

COMMAND = "!athenasec-endpoint.py"
ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")


@dataclass(frozen=True)
class DispatchResult:
    agent_id: str
    action_id: str
    status: str


class WazuhEndpointDispatcher:
    def __init__(self, transport: WazuhTransport, *, enabled=False):
        self.transport = transport
        self.enabled = enabled

    def dispatch(self, job, *, action_id, authorization_verified=False):
        if not ACTION_ID.fullmatch(action_id):
            raise ValueError("Invalid action ID")

        action = validate(job)

        if not authorization_verified:
            raise PermissionError("Exact-action authorization required")

        if not self.enabled:
            raise RuntimeError("Endpoint dispatch is disabled")

        agent_id = action["agent_id"]

        # Revalidate the exact agent immediately before dispatch.
        agent = self.transport.get_agent(agent_id)
        if agent["agent_id"] != agent_id or agent["status"] != "active":
            raise RuntimeError("Agent identity or status mismatch")

        payload = {
            "version": 1,
            "action_id": action_id,
            "action": action["action"],
            "agent_id": agent_id,
            "target_type": action["target_type"],
            "target": action["target"],
            "parameters": action["parameters"],
        }

        encoded = base64.urlsafe_b64encode(
            json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii")

        response = self.transport.client.put(
            f"{self.transport.base_url}/active-response",
            params={"agents_list": agent_id},
            headers={
                "Authorization": f"Bearer {self.transport.token}",
            },
            json={
                "command": COMMAND,
                "arguments": [encoded],
            },
        )

        response.raise_for_status()
        result = response.json()

        if not isinstance(result, dict) or result.get("error") != 0:
            raise RuntimeError("Wazuh rejected active response")

        data = result.get("data")
        if not isinstance(data, dict):
            raise RuntimeError("Invalid Wazuh dispatch result")

        if data.get("total_affected_items") != 1:
            raise RuntimeError("Expected exactly one affected agent")

        return DispatchResult(
            agent_id=agent_id,
            action_id=action_id,
            status="DISPATCHED_UNVERIFIED",
        )
