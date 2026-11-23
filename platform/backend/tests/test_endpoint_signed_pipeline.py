"""Backend authorization -> signed Wazuh dispatch -> endpoint verification.

All HTTP requests are mocked. No live endpoint execution.
"""
import json
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

ROOT = Path(
    "/opt/athenasec/scripts/host-responders/"
    "athenasec-endpoint-responder"
)
sys.path.insert(0, str(ROOT))

from app.schemas import (
    ProposedActionRecord,
    IncidentPolicyDecisionRecord,
)
from app.services.approvals.action_approval import (
    create_approval_request,
)
from app.services.storage.incident_response_store import (
    InMemoryIncidentResponseStore,
)
from app.services.cortex.endpoint_authorization import (
    issue_endpoint_authorization,
)

from signed_dispatch import SignedEndpointDispatcher
from secure_receiver import parse_authorized_message
from wazuh_transport import WazuhTransport

from base64 import urlsafe_b64encode

KEY = b"athenasec-integration-test-only-key-32-bytes"
CASES = [
    ("isolate_host", "endpoint", "endpoint", "endpoint-001",
     {"duration_minutes": 30}),
    ("suspend_user_session", "account", "account", "test-user",
     {"duration_minutes": 30}),
    ("kill_process", "other", "process", "1234", {}),
    ("quarantine_file", "other", "file", "a" * 64, {}),
    ("reset_password", "account", "account", "test-user", {}),
]


def setup_action(name, backend_type, target, parameters, approved=True):
    now = datetime.now(timezone.utc) - timedelta(seconds=10)
    store = InMemoryIncidentResponseStore()

    action = ProposedActionRecord(
        proposed_action_id="PACT-001",
        incident_id="INC-001",
        investigation_id="INV-001",
        action_type=name,
        target_type=backend_type,
        target=target,
        parameters=parameters,
        reversible=False,
        reason="Mock integration test",
        proposed_at=now,
    )
    policy = IncidentPolicyDecisionRecord(
        decision_id="PDEC-001",
        incident_id="INC-001",
        proposed_action_id="PACT-001",
        policy_id="POL-001",
        outcome="APPROVAL_REQUIRED",
        reason="Human approval required",
        decided_at=now,
    )
    approval = create_approval_request(
        proposed_action=action,
        policy_decision=policy,
        requested_at=now,
        expires_at=now + timedelta(minutes=15),
    )

    if approved:
        approval = approval.model_copy(update={
            "status": "APPROVED",
            "decided_at": now,
            "decided_by": "test-approver",
        })

    store.save_proposed_action(action)
    store.save_policy_decision(policy)
    store.save_approval_request(approval)
    return store, action, policy, approval


def sign(store, action, policy, approval, *, enabled=True):
    return issue_endpoint_authorization(
        store=store,
        proposed_action_id=action.proposed_action_id,
        policy_decision_id=policy.decision_id,
        approval_id=approval.approval_id,
        agent_id="001",
        signing_key=KEY,
        response_mode="SUPERVISED",
        execution_enabled=enabled,
        target_protection_check=lambda **kwargs: False,
    )


def job(name, wire_type, target, parameters):
    return {
        "dataType": "other",
        "config": {"action": name},
        "data": {
            "agent_id": "001",
            "target_type": wire_type,
            "target": target,
            "parameters": parameters,
        },
    }


def make_dispatcher():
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

    return SignedEndpointDispatcher(
        transport,
        verification_key=KEY,
        enabled=True,
    ), requests


@pytest.fixture(autouse=True)
def configure_test_security(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "true")

    key = tmp_path / "signing-key"
    agent = tmp_path / "agent-id"
    key.write_bytes(KEY)
    agent.write_text("001")
    key.chmod(0o600)
    agent.chmod(0o600)

    monkeypatch.setenv("ATHENASEC_ENDPOINT_KEY_FILE", str(key))
    monkeypatch.setenv("ATHENASEC_ENDPOINT_AGENT_ID_FILE", str(agent))
    monkeypatch.setenv(
        "ATHENASEC_ENDPOINT_REPLAY_DB",
        str(tmp_path / "replay.sqlite"),
    )


@pytest.mark.parametrize(
    "name,backend_type,wire_type,target,parameters",
    CASES,
)
def test_complete_signed_pipeline(
    name, backend_type, wire_type, target, parameters
):
    store, action, policy, approval = setup_action(
        name, backend_type, target, parameters
    )

    document = sign(store, action, policy, approval)
    dispatcher, requests = make_dispatcher()

    result = dispatcher.dispatch(
        job(name, wire_type, target, parameters),
        action_id=action.proposed_action_id,
        signed_document=document,
    )

    assert result.status == "DISPATCHED_UNVERIFIED"
    assert len(requests) == 2

    request_body = json.loads(requests[-1].content)
    assert request_body["command"] == "!athenasec-endpoint.py"

    agent_message = {
        "version": 1,
        "command": "add",
        "parameters": {
            "extra_args": request_body["arguments"],
        },
    }

    verified = parse_authorized_message(agent_message)

    assert verified["action"] == name
    assert verified["target"] == target
    assert verified["agent_id"] == "001"
    assert verified["target_type"] == wire_type

    # Agent-side authorization is single-use.
    with pytest.raises(PermissionError, match="Replayed"):
        parse_authorized_message(agent_message)


def test_pending_approval_cannot_dispatch():
    store, action, policy, approval = setup_action(
        "isolate_host", "endpoint", "endpoint-001",
        {"duration_minutes": 30}, approved=False
    )

    with pytest.raises(PermissionError):
        sign(store, action, policy, approval)


def test_execution_kill_switch_prevents_signing(monkeypatch):
    store, action, policy, approval = setup_action(
        "isolate_host", "endpoint", "endpoint-001",
        {"duration_minutes": 30}
    )

    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "false")

    with pytest.raises(PermissionError, match="disabled"):
        sign(store, action, policy, approval)


def test_dispatch_fails_closed_without_signed_document():
    dispatcher, requests = make_dispatcher()

    with pytest.raises(PermissionError):
        dispatcher.dispatch(
            job("isolate_host", "endpoint", "endpoint-001",
                {"duration_minutes": 30}),
            action_id="PACT-001",
            signed_document={},
        )

    assert requests == []


def test_signed_action_cannot_change_target():
    store, action, policy, approval = setup_action(
        "isolate_host", "endpoint", "endpoint-001",
        {"duration_minutes": 30}
    )
    document = sign(store, action, policy, approval)
    dispatcher, requests = make_dispatcher()

    with pytest.raises(PermissionError):
        dispatcher.dispatch(
            job("isolate_host", "endpoint", "endpoint-999",
                {"duration_minutes": 30}),
            action_id="PACT-001",
            signed_document=document,
        )

    assert requests == []
