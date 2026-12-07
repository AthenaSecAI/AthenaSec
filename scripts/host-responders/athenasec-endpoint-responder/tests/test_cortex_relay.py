import json
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cortex_relay import SignedEnvelopeRelay, build_dispatcher
from wazuh_transport import WazuhTransport


def test_relay_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ATHENASEC_ENDPOINT_DISPATCH_ENABLED", raising=False)
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "false")
    assert build_dispatcher() is None


def test_kill_switch_overrides_dispatch_flag(monkeypatch):
    monkeypatch.setenv("ATHENASEC_ENDPOINT_DISPATCH_ENABLED", "true")
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "false")
    assert build_dispatcher() is None


def test_missing_configuration_fails_closed(monkeypatch):
    monkeypatch.setenv("ATHENASEC_ENDPOINT_DISPATCH_ENABLED", "true")
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "true")
    monkeypatch.delenv("ATHENASEC_ENDPOINT_WAZUH_URL", raising=False)
    monkeypatch.delenv("ATHENASEC_ENDPOINT_WAZUH_TOKEN_FILE", raising=False)
    with pytest.raises(RuntimeError):
        build_dispatcher()


def test_relay_never_needs_signing_key():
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
            "data": {
                "total_affected_items": 1,
                "affected_items": [{"id": "001"}],
            },
        })

    transport = WazuhTransport(
        base_url="https://wazuh.example:55000",
        token="test-token",
        http_client=httpx.Client(
            transport=httpx.MockTransport(handler)
        ),
    )

    job = {
        "dataType": "other",
        "config": {"action": "isolate_host"},
        "data": {
            "agent_id": "001",
            "target_type": "endpoint",
            "target": "endpoint-001",
            "parameters": {"duration_minutes": 30},
        },
    }

    document = {
        "version": 1,
        "action_id": "PACT-001",
        "action": "isolate_host",
        **job["data"],
        "authorization": {
            "issued_at": 100,
            "expires_at": 200,
            "nonce": "a" * 32,
            "signature": "b" * 64,
        },
    }

    result = SignedEnvelopeRelay(transport).dispatch(
        job,
        action_id="PACT-001",
        signed_document=document,
    )

    assert result.status == "DISPATCHED_UNVERIFIED"
    assert len(requests) == 2

    body = json.loads(requests[1].content)
    assert body["command"] == "!athenasec-endpoint.py"
    assert requests[1].url.params["agents_list"] == "001"


def test_unsigned_document_rejected():
    transport = WazuhTransport(
        base_url="https://wazuh.example:55000",
        token="test-token",
    )

    job = {
        "dataType": "other",
        "config": {"action": "reset_password"},
        "data": {
            "agent_id": "001",
            "target_type": "account",
            "target": "test-user",
            "parameters": {},
        },
    }

    with pytest.raises(PermissionError):
        SignedEnvelopeRelay(transport).dispatch(
            job,
            action_id="PACT-001",
            signed_document={},
        )
