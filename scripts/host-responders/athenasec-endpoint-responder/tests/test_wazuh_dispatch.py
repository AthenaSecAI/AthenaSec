import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wazuh_transport import WazuhTransport
from wazuh_dispatch import WazuhEndpointDispatcher


def job():
    return {
        "dataType": "other",
        "config": {"action": "isolate_host"},
        "data": {
            "target_type": "endpoint",
            "target": "endpoint-001",
            "agent_id": "001",
            "parameters": {"duration_minutes": 30},
        },
    }


def make_dispatcher(*, enabled=True, affected=1):
    requests = []

    def handler(request):
        requests.append(request)

        if request.method == "GET":
            return httpx.Response(200, json={
                "error": 0,
                "data": {
                    "affected_items": [
                        {"id": "001", "status": "active"}
                    ]
                },
            })

        return httpx.Response(200, json={
            "error": 0,
            "data": {"total_affected_items": affected},
        })

    transport = WazuhTransport(
        base_url="https://wazuh.example:55000",
        token="test-token",
        http_client=httpx.Client(
            transport=httpx.MockTransport(handler)
        ),
    )

    return WazuhEndpointDispatcher(
        transport, enabled=enabled
    ), requests


def test_dispatch_to_exact_agent():
    dispatcher, requests = make_dispatcher()

    result = dispatcher.dispatch(
        job(),
        action_id="PACT-001",
        authorization_verified=True,
    )

    assert result.status == "DISPATCHED_UNVERIFIED"
    assert result.agent_id == "001"
    assert len(requests) == 2
    assert requests[1].method == "PUT"
    assert requests[1].url.path == "/active-response"
    assert requests[1].url.params["agents_list"] == "001"

    body = __import__("json").loads(requests[1].content)
    assert body["command"] == "!athenasec-endpoint.py"
    assert len(body["arguments"]) == 1


def test_default_dispatch_disabled():
    dispatcher, requests = make_dispatcher(enabled=False)

    with pytest.raises(RuntimeError, match="disabled"):
        dispatcher.dispatch(
            job(), action_id="PACT-001",
            authorization_verified=True,
        )

    assert requests == []


def test_missing_authorization_rejected():
    dispatcher, requests = make_dispatcher()

    with pytest.raises(PermissionError):
        dispatcher.dispatch(job(), action_id="PACT-001")

    assert requests == []


def test_invalid_action_id_rejected():
    dispatcher, requests = make_dispatcher()

    with pytest.raises(ValueError):
        dispatcher.dispatch(
            job(), action_id="../unsafe",
            authorization_verified=True,
        )

    assert requests == []


def test_multiple_affected_agents_rejected():
    dispatcher, _ = make_dispatcher(affected=2)

    with pytest.raises(RuntimeError, match="exactly one"):
        dispatcher.dispatch(
            job(), action_id="PACT-001",
            authorization_verified=True,
        )
