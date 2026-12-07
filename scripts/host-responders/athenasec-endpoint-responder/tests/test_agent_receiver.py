import base64
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_receiver import parse_message
from wazuh_dispatch import WazuhEndpointDispatcher
from wazuh_transport import WazuhTransport
import httpx


def build_message(action):
    encoded = base64.urlsafe_b64encode(
        json.dumps(action).encode()
    ).decode()
    return {
        "version": 1,
        "command": "add",
        "parameters": {"extra_args": [encoded]},
    }


def action(action_type="isolate_host"):
    types = {
        "isolate_host": ("endpoint", "endpoint-001", {"duration_minutes": 30}),
        "suspend_user_session": ("account", "test-user", {"duration_minutes": 30}),
        "kill_process": ("process", "1234", {}),
        "quarantine_file": ("file", "a" * 64, {}),
        "reset_password": ("account", "test-user", {}),
    }
    target_type, target, options = types[action_type]
    return {
        "version": 1,
        "action_id": "PACT-001",
        "action": action_type,
        "agent_id": "001",
        "target_type": target_type,
        "target": target,
        "parameters": options,
    }


@pytest.mark.parametrize("name", [
    "isolate_host", "suspend_user_session",
    "kill_process", "quarantine_file", "reset_password",
])
def test_all_action_envelopes(name):
    result = parse_message(build_message(action(name)))
    assert result["action"] == name


def test_rejects_invalid_command():
    message = build_message(action())
    message["command"] = "delete"
    with pytest.raises(ValueError):
        parse_message(message)


def test_rejects_extra_fields():
    payload = action()
    payload["shell"] = "anything"
    with pytest.raises(ValueError):
        parse_message(build_message(payload))


def test_rejects_invalid_agent():
    payload = action()
    payload["agent_id"] = "all"
    with pytest.raises(ValueError):
        parse_message(build_message(payload))


def test_rejects_invalid_duration():
    payload = action()
    payload["parameters"]["duration_minutes"] = True
    with pytest.raises(ValueError):
        parse_message(build_message(payload))


def test_rejects_untrusted_process_target():
    payload = action("kill_process")
    payload["target"] = "1234; command"
    with pytest.raises(ValueError):
        parse_message(build_message(payload))


def test_dispatch_payload_can_be_read_by_agent():
    requests = []

    def handler(request):
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={
                "error": 0,
                "data": {"affected_items": [
                    {"id": "001", "status": "active"}
                ]},
            })
        return httpx.Response(200, json={
            "error": 0,
            "data": {"total_affected_items": 1},
        })

    transport = WazuhTransport(
        base_url="https://wazuh.example:55000",
        token="test-token",
        http_client=httpx.Client(
            transport=httpx.MockTransport(handler)
        ),
    )
    dispatcher = WazuhEndpointDispatcher(transport, enabled=True)

    proposed = action()
    job = {
        "dataType": "other",
        "config": {"action": proposed["action"]},
        "data": {
            "target_type": proposed["target_type"],
            "target": proposed["target"],
            "agent_id": proposed["agent_id"],
            "parameters": proposed["parameters"],
        },
    }

    dispatcher.dispatch(
        job, action_id="PACT-001", authorization_verified=True
    )

    request_body = json.loads(requests[-1].content)
    message = {
        "version": 1,
        "command": "add",
        "parameters": {
            "extra_args": request_body["arguments"],
        },
    }

    parsed = parse_message(message)
    assert parsed["action_id"] == "PACT-001"
    assert parsed["agent_id"] == "001"
    assert parsed["action"] == "isolate_host"
