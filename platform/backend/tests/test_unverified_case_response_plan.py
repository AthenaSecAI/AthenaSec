from datetime import datetime, timezone
from types import SimpleNamespace
import pytest

from app.services.policy.structured_action_policy import (
    apply_structured_action_policy, process_structured_policy_outcomes,
)
from app.services.storage.incident_response_store import InMemoryIncidentResponseStore

class StubInvestigation(SimpleNamespace):
    def model_copy(self, *, update):
        values = vars(self).copy()
        values.update(update)
        return StubInvestigation(**values)


def make_investigation(label="brute_force", verified=False):
    return StubInvestigation(
        incident_id="INC-CASE-STATUS",
        investigation_id="INV-CASE-STATUS",
        response_proposal=object(),
        response_proposal_error=None,
        action_policy_decisions=[],
        proposed_actions=[],
        analysis_verification=SimpleNamespace(verified=verified),
        ml_prediction=SimpleNamespace(classification=label),
    )

@pytest.mark.parametrize("label,verified,expect_case", [
    ("brute_force", False, True),
    ("privilege_misuse", False, True),
    ("privilege_escalation", False, True),
    ("brute_force", True, False),
    ("benign", False, False),
])
def test_case_status_matches_persisted_case(label, verified, expect_case):
    investigation = make_investigation(label, verified)
    updated = apply_structured_action_policy(investigation)
    store = InMemoryIncidentResponseStore()
    result = process_structured_policy_outcomes(
        investigation=updated,
        store=store,
        now=datetime(2026, 11, 23, tzinfo=timezone.utc),
    )
    assert updated.response_plan.status == ("create_case" if expect_case else "no_action")
    assert result["outcome"] == ("case_created" if expect_case else "no_action")
    assert len(store.list_incident_cases("INC-CASE-STATUS")) == int(expect_case)
    assert not updated.response_plan.response_allowed
    assert not updated.response_plan.actions
