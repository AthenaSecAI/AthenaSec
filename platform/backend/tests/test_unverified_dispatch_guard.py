"""Regression: Cortex dispatch is not equivalent to endpoint execution."""

from datetime import datetime, timezone

from app.schemas import IncidentPolicyDecisionRecord, ProposedActionRecord
from app.services.execution.structured_execution import (
    StructuredExecutorResult,
    execute_structured_action,
)
from app.services.storage.incident_response_store import InMemoryIncidentResponseStore


class DispatchOnly:
    def execute(self, _action):
        return StructuredExecutorResult(
            message="Cortex dispatched",
            details={"cortex_result": {"full": {"status": "DISPATCHED_UNVERIFIED"}}},
        )


def test_dispatch_receipt_does_not_mark_completed():
    when = datetime(2026, 11, 19, tzinfo=timezone.utc)
    action = ProposedActionRecord(
        proposed_action_id="PACT-DISPATCH-GUARD-1",
        incident_id="INC-DISPATCH-GUARD-1",
        investigation_id="INV-DISPATCH-GUARD-1",
        action_type="block_ip",
        target_type="ip",
        target="8.8.8.8",
        parameters={"duration_minutes": 10},
        reversible=True,
        rollback_action_type="unblock_ip",
        rollback_parameters={},
        reason="test-only",
        proposed_at=when,
    )
    policy = IncidentPolicyDecisionRecord(
        decision_id="PDEC-DISPATCH-GUARD-1",
        incident_id=action.incident_id,
        proposed_action_id=action.proposed_action_id,
        policy_id="POL-DISPATCH-GUARD-1",
        outcome="AUTO_ALLOWED",
        reason="test-only",
        decided_at=when,
    )
    store = InMemoryIncidentResponseStore()
    store.save_proposed_action(action)
    store.save_policy_decision(policy)
    outcome = execute_structured_action(
        store=store,
        proposed_action=action,
        policy_decision=policy,
        executor=DispatchOnly(),
        autonomous_response_enabled=True,
        now=when,
    )
    assert outcome.outcome == "blocked"
    assert outcome.response_action is not None
    assert outcome.response_action.status == "started"
    assert outcome.action_result is None
    assert outcome.incident_case is not None
