import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.schemas import ProposedActionRecord, IncidentPolicyDecisionRecord
from app.services.approvals.action_approval import create_approval_request
from app.services.storage.incident_response_store import InMemoryIncidentResponseStore
from app.services.cortex.endpoint_authorization import issue_endpoint_authorization

ROOT = Path("/opt/athenasec/scripts/host-responders/athenasec-endpoint-responder")
sys.path.insert(0, str(ROOT))

from action_auth import verify_action
from worker import validate

KEY = b"test-only-cross-component-key-at-least-32-bytes"
NOW = 1795000000

CASES = [
    ("isolate_host", "endpoint", "endpoint", "endpoint-001", {"duration_minutes": 30}),
    ("suspend_user_session", "account", "account", "test-user", {"duration_minutes": 30}),
    ("kill_process", "other", "process", "1234", {}),
    ("quarantine_file", "other", "file", "a" * 64, {}),
    ("reset_password", "account", "account", "test-user", {}),
]


@pytest.mark.parametrize(
    "name,backend_type,wire_type,target,parameters",
    CASES,
)
def test_all_actions_have_matching_signed_contract(
    tmp_path, monkeypatch,
    name, backend_type, wire_type, target, parameters,
):
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "true")
    created = datetime.fromtimestamp(NOW - 60, timezone.utc)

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
        reason="Test-only authorization",
        proposed_at=created,
    )

    policy = IncidentPolicyDecisionRecord(
        decision_id="PDEC-001",
        incident_id="INC-001",
        proposed_action_id=action.proposed_action_id,
        policy_id="POL-TEST",
        outcome="APPROVAL_REQUIRED",
        reason="Human approval required",
        decided_at=created,
    )

    approval = create_approval_request(
        proposed_action=action,
        policy_decision=policy,
        requested_at=created,
        expires_at=created + timedelta(hours=2),
    ).model_copy(update={
        "status": "APPROVED",
        "decided_at": created + timedelta(seconds=1),
        "decided_by": "test-analyst",
    })

    store.save_proposed_action(action)
    store.save_policy_decision(policy)
    store.save_approval_request(approval)

    signed = issue_endpoint_authorization(
        store=store,
        proposed_action_id=action.proposed_action_id,
        policy_decision_id=policy.decision_id,
        approval_id=approval.approval_id,
        agent_id="001",
        signing_key=KEY,
        response_mode="SUPERVISED",
        execution_enabled=True,
        target_protection_check=lambda **kwargs: False,
        now=NOW,
    )

    verified = verify_action(
        signed,
        key=KEY,
        expected_agent_id="001",
        replay_db=tmp_path / "replay.sqlite",
        now=NOW + 1,
    )

    assert verified["target_type"] == wire_type

    job = {
        "dataType": "other",
        "config": {"action": name},
        "data": {
            "agent_id": verified["agent_id"],
            "target_type": verified["target_type"],
            "target": verified["target"],
            "parameters": verified["parameters"],
        },
    }

    assert validate(job)["action"] == name


def test_kill_process_backend_type_must_not_be_process(monkeypatch):
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "true")
    # AthenaSec currently uses "other", not "process", in its schema.
    from app.services.cortex.endpoint_authorization import ACTIONS
    assert ACTIONS["kill_process"] == ("other", "process")
    assert ACTIONS["quarantine_file"] == ("other", "file")
