import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cortex_relay import SignedEnvelopeRelay
from wazuh_transport import WazuhTransport


def job():
    return {
        "dataType": "other",
        "config": {"action": "isolate_host"},
        "data": {
            "agent_id": "001",
            "target_type": "endpoint",
            "target": "athenasec-endpoint-lab-v2",
            "parameters": {"duration_minutes": 5},
        },
    }


def signed_document():
    return {
        "version": 1,
        "action_id": "PACT-LAB-001",
        "action": "isolate_host",
        **job()["data"],
        "authorization": {
            "issued_at": 100,
            "expires_at": 200,
            "nonce": "a" * 32,
            "signature": "b" * 64,
        },
    }


@pytest.mark.parametrize("agent_item", [
    "001",
    {"id": "001"},
])
def test_wazuh_acknowledgment_formats(agent_item):
    def handler(request):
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
            "data": {
                "total_affected_items": 1,
                "affected_items": [agent_item],
            },
        })

    client = httpx.Client(
        transport=httpx.MockTransport(handler)
    )

    transport = WazuhTransport(
        base_url="https://wazuh.example:55000",
        token="test-only",
        http_client=client,
    )

    result = SignedEnvelopeRelay(transport).dispatch(
        job(),
        action_id="PACT-LAB-001",
        signed_document=signed_document(),
    )

    assert result.status == "DISPATCHED_UNVERIFIED"
    assert result.agent_id == "001"


def test_rejects_wrong_agent_acknowledgment():
    def handler(request):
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
            "data": {
                "total_affected_items": 1,
                "affected_items": ["002"],
            },
        })

    transport = WazuhTransport(
        base_url="https://wazuh.example:55000",
        token="test-only",
        http_client=httpx.Client(
            transport=httpx.MockTransport(handler)
        ),
    )

    with pytest.raises(RuntimeError):
        SignedEnvelopeRelay(transport).dispatch(
            job(),
            action_id="PACT-LAB-001",
            signed_document=signed_document(),
        )
