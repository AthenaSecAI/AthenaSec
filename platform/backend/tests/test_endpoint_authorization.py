import os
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

KEY = b"test-only-endpoint-signing-key-32-bytes-long"
NOW = 1795000000


def setup_records(*, outcome="APPROVAL_REQUIRED", approved=True):
    store = InMemoryIncidentResponseStore()
    created = datetime.fromtimestamp(NOW - 60, timezone.utc)

    action = ProposedActionRecord(
        proposed_action_id="PACT-001",
        incident_id="INC-001",
        investigation_id="INV-001",
        action_type="isolate_host",
        target_type="endpoint",
        target="endpoint-001",
        parameters={"duration_minutes": 30},
        reversible=True,
        rollback_action_type="restore_host",
        rollback_parameters={},
        reason="Verified containment test",
        proposed_at=created,
    )

    policy = IncidentPolicyDecisionRecord(
        decision_id="PDEC-001",
        incident_id="INC-001",
        proposed_action_id=action.proposed_action_id,
        policy_id="POL-001",
        outcome=outcome,
        reason="Test decision",
        decided_at=created,
    )

    store.save_proposed_action(action)
    store.save_policy_decision(policy)

    approval_id = None
    if outcome == "APPROVAL_REQUIRED":
        approval = create_approval_request(
            proposed_action=action,
            policy_decision=policy,
            requested_at=created,
            expires_at=created + timedelta(hours=2),
        )
        if approved:
            approval = approval.model_copy(update={
                "status": "APPROVED",
                "decided_at": created + timedelta(seconds=1),
                "decided_by": "test-analyst",
            })
        store.save_approval_request(approval)
        approval_id = approval.approval_id

    return store, action, policy, approval_id


@pytest.fixture(autouse=True)
def enable_test_mode(monkeypatch):
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "true")


def sign(store, action, policy, approval_id, **overrides):
    params = dict(
        store=store,
        proposed_action_id=action.proposed_action_id,
        policy_decision_id=policy.decision_id,
        approval_id=approval_id,
        agent_id="001",
        signing_key=KEY,
        response_mode="SUPERVISED",
        execution_enabled=True,
        target_protection_check=lambda **kwargs: False,
        now=NOW,
    )
    params.update(overrides)
    return issue_endpoint_authorization(**params)


def test_approved_action_signed_and_verifiable(tmp_path):
    store, action, policy, approval_id = setup_records()
    document = sign(store, action, policy, approval_id)
    verified = verify_action(
        document,
        key=KEY,
        expected_agent_id="001",
        replay_db=tmp_path / "replay.sqlite",
        now=NOW + 1,
    )
    assert verified["action_id"] == action.proposed_action_id
    assert verified["target"] == action.target


def test_pending_approval_denied():
    store, action, policy, approval_id = setup_records(approved=False)
    with pytest.raises(PermissionError):
        sign(store, action, policy, approval_id)


def test_missing_approval_denied():
    store, action, policy, _ = setup_records()
    with pytest.raises(PermissionError):
        sign(store, action, policy, None)


def test_denied_policy_rejected():
    store, action, policy, approval_id = setup_records(outcome="NOT_ALLOWED")
    with pytest.raises(PermissionError):
        sign(store, action, policy, approval_id)


def test_kill_switch_denied(monkeypatch):
    store, action, policy, approval_id = setup_records()
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "false")
    with pytest.raises(PermissionError, match="disabled"):
        sign(store, action, policy, approval_id)


def test_shadow_mode_denied():
    store, action, policy, approval_id = setup_records()
    with pytest.raises(PermissionError, match="disabled"):
        sign(store, action, policy, approval_id, response_mode="SHADOW")


def test_protected_target_denied():
    store, action, policy, approval_id = setup_records()
    with pytest.raises(PermissionError):
        sign(
            store, action, policy, approval_id,
            target_protection_check=lambda **kwargs: True,
        )


def test_missing_protection_service_denied():
    store, action, policy, approval_id = setup_records()
    with pytest.raises(PermissionError):
        sign(
            store, action, policy, approval_id,
            target_protection_check=None,
        )


def test_approval_cannot_authorize_modified_action():
    store, action, policy, approval_id = setup_records()
    changed = action.model_copy(update={"target": "endpoint-999"})
    store.save_proposed_action(changed)

    with pytest.raises(PermissionError):
        sign(store, action, policy, approval_id)


def test_signature_is_bound_to_agent(tmp_path):
    store, action, policy, approval_id = setup_records()
    document = sign(store, action, policy, approval_id)

    with pytest.raises(PermissionError):
        verify_action(
            document,
            key=KEY,
            expected_agent_id="002",
            replay_db=tmp_path / "replay.sqlite",
            now=NOW + 1,
        )
