import json
import secrets
import sys
import time
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from action_auth import sign_action
from signed_dispatch import SignedEndpointDispatcher
from wazuh_transport import WazuhTransport

KEY = b"test-only-signing-key-at-least-32-bytes"


def make_job():
    return {
        "dataType": "other",
        "config": {"action": "isolate_host"},
        "data": {
            "agent_id": "001",
            "target_type": "endpoint",
            "target": "endpoint-001",
            "parameters": {"duration_minutes": 30},
        },
    }


def make_signed():
    job = make_job()
    return sign_action(
        {
            "version": 1,
            "action_id": "PACT-001",
            "action": job["config"]["action"],
            **job["data"],
        },
        key=KEY,
        nonce=secrets.token_hex(16),
        now=int(time.time()) - 1,
    )


def make_dispatcher(enabled=False, affected_id="001"):
    requests = []

    def handle(request):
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
            "data": {
                "total_affected_items": 1,
                "affected_items": [{"id": affected_id}],
            },
        })

    transport = WazuhTransport(
        base_url="https://wazuh.example:55000",
        token="test-token",
        http_client=httpx.Client(
            transport=httpx.MockTransport(handle)
        ),
    )
    return SignedEndpointDispatcher(
        transport,
        verification_key=KEY,
        enabled=enabled,
    ), requests


def test_dispatch_disabled_by_default():
    dispatcher, requests = make_dispatcher()
    with pytest.raises(RuntimeError, match="disabled"):
        dispatcher.dispatch(
            make_job(),
            action_id="PACT-001",
            signed_document=make_signed(),
        )
    assert requests == []


def test_unsigned_request_rejected():
    dispatcher, requests = make_dispatcher(enabled=True)
    with pytest.raises(PermissionError):
        dispatcher.dispatch(
            make_job(),
            action_id="PACT-001",
            signed_document={},
        )
    assert requests == []


def test_tampered_target_rejected():
    dispatcher, requests = make_dispatcher(enabled=True)
    document = make_signed()
    document["target"] = "endpoint-002"
    with pytest.raises(PermissionError):
        dispatcher.dispatch(
            make_job(),
            action_id="PACT-001",
            signed_document=document,
        )
    assert requests == []


def test_expired_request_rejected():
    dispatcher, requests = make_dispatcher(enabled=True)
    document = make_signed()
    document["authorization"]["expires_at"] = 1
    with pytest.raises(PermissionError):
        dispatcher.dispatch(
            make_job(),
            action_id="PACT-001",
            signed_document=document,
        )
    assert requests == []


def test_wrong_dispatch_target_rejected():
    dispatcher, _ = make_dispatcher(
        enabled=True, affected_id="002"
    )
    with pytest.raises(RuntimeError, match="identity"):
        dispatcher.dispatch(
            make_job(),
            action_id="PACT-001",
            signed_document=make_signed(),
        )


def test_signed_dispatch_preserves_authorization():
    dispatcher, requests = make_dispatcher(enabled=True)
    document = make_signed()

    result = dispatcher.dispatch(
        make_job(),
        action_id="PACT-001",
        signed_document=document,
    )

    assert result.status == "DISPATCHED_UNVERIFIED"
    assert len(requests) == 2

    body = json.loads(requests[-1].content)
    assert body["command"] == "!athenasec-endpoint.py"

    from base64 import urlsafe_b64decode

    recovered = json.loads(
        urlsafe_b64decode(body["arguments"][0])
    )
    assert recovered == document
