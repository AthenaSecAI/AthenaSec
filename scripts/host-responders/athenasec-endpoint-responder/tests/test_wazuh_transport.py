import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wazuh_transport import WazuhTransport


def make_transport(agent_id="001", status="active"):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={
            "error": 0,
            "data": {"affected_items": [
                {"id": agent_id, "status": status}
            ]},
        })

    client = httpx.Client(transport=httpx.MockTransport(handler))
    return WazuhTransport(
        base_url="https://wazuh.example:55000",
        token="test-token",
        http_client=client,
    ), requests


def test_authenticated_agent_lookup():
    transport, requests = make_transport()
    assert transport.get_agent("001") == {
        "agent_id": "001",
        "status": "active",
    }
    assert len(requests) == 1
    assert requests[0].method == "GET"
    assert requests[0].url.path == "/agents"
    assert requests[0].url.params["agents_list"] == "001"
    assert requests[0].headers["Authorization"] == "Bearer test-token"


@pytest.mark.parametrize("value", [
    "000", "all", "001,002", "../001", "", "abc", "001;cmd",
])
def test_rejects_unsafe_agent_id(value):
    transport, requests = make_transport()
    with pytest.raises(ValueError):
        transport.get_agent(value)
    assert requests == []


def test_rejects_wrong_agent():
    transport, _ = make_transport(agent_id="002")
    with pytest.raises(RuntimeError, match="identity mismatch"):
        transport.get_agent("001")


def test_rejects_disconnected_agent():
    transport, _ = make_transport(status="disconnected")
    with pytest.raises(RuntimeError, match="not active"):
        transport.get_agent("001")


def test_requires_https():
    with pytest.raises(ValueError):
        WazuhTransport(base_url="http://localhost:55000", token="test")


def test_requires_authentication():
    with pytest.raises(ValueError):
        WazuhTransport(base_url="https://localhost:55000", token="")
