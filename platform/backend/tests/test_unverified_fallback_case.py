
from datetime import datetime, timezone
from types import SimpleNamespace
import pytest

from app.services.policy.structured_action_policy import (
    process_structured_policy_outcomes,
)
from app.services.storage.incident_response_store import (
    InMemoryIncidentResponseStore,
)

@pytest.mark.parametrize("label,verified,expected", [
    ("brute_force", False, "case_created"),
    ("privilege_misuse", False, "case_created"),
    ("brute_force", True, "no_action"),
    ("benign", False, "no_action"),
])
def test_unverified_malicious_case(label, verified, expected):
    store = InMemoryIncidentResponseStore()
    investigation = SimpleNamespace(
        incident_id="INC-EVIDENCE-TEST",
        investigation_id="INV-EVIDENCE-TEST",
        response_proposal=object(),
        response_proposal_error=None,
        action_policy_decisions=[],
        proposed_actions=[],
        analysis_verification=SimpleNamespace(verified=verified),
        ml_prediction=SimpleNamespace(classification=label),
    )
    result = process_structured_policy_outcomes(
        investigation=investigation,
        store=store,
        now=datetime(2026, 11, 23, tzinfo=timezone.utc),
    )
    assert result["outcome"] == expected
    cases = store.list_incident_cases("INC-EVIDENCE-TEST")
    assert len(cases) == (
        1 if expected == "case_created" else 0
    )
    if cases:
        assert cases[0].policy_decision_id is None
        assert "unverified" in cases[0].reason.lower()
