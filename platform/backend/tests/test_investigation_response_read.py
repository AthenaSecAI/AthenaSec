from datetime import timedelta

from app.schemas import ContainmentExpiryRecord, IncidentPolicyDecisionRecord
from app.services.containment.containment_expiry import containment_expiry_id
from app.services.containment.containment_expiry_store import InMemoryContainmentExpiryStore
from app.services.investigations.investigation_store import InMemoryInvestigationStore
from tests.test_investigation_list_stores import BASE, seed
from tests.test_responses_route import client_for, fill, responses


def test_structured_run_is_available_for_the_linked_investigation(responses):
    fill(responses)
    client = client_for(responses)

    legacy = client.get("/api/v1/investigations/INV-ALT-1").json()
    assert legacy["execution_result"] is None

    detail = client.get("/api/v1/investigations/INV-ALT-1/responses")
    assert detail.status_code == 200
    run = detail.json()["items"][0]
    assert run == client.get("/api/v1/responses").json()["items"][0]
    assert run["result"]["status"] == "completed"
    assert run["verification"]["status"] == "SUCCESS"
    assert run["restoration_status"] == "unverified"

    assert client.get("/api/v1/investigations/ALT-1/responses").json() == detail.json()
    assert client.get("/api/v1/investigations/INV-ALT-2/responses").json()["items"] == []
    assert client_for(responses, authenticated=False).get(
        "/api/v1/investigations/INV-ALT-1/responses",
    ).status_code == 401


def test_automatic_execution_and_restoration_use_separate_authoritative_records(responses):
    fill(responses)
    investigations = seed(InMemoryInvestigationStore())
    proposal = responses.get_proposed_action("PACT-1")
    policy = IncidentPolicyDecisionRecord(
        decision_id="POLICY-DECISION", incident_id="INC-A", proposed_action_id="PACT-1",
        policy_id="SCOPED-FIXTURE", outcome="AUTO_ALLOWED", reason="Eligible", decided_at=BASE,
        action_policy_version=4,
    )
    responses.save_policy_decision(policy)
    summary = investigations.get("ALT-1")
    investigations.save(summary.model_copy(update={
        "proposed_actions": [proposal], "action_policy_decisions": [policy],
        "response_plan": summary.response_plan.model_copy(update={"response_allowed": False, "actions": []}),
    }))
    action = responses.get_response_action("RACT-1")
    responses.save_response_action(action.model_copy(update={"approval_id": None}))
    for record, save, job in (
        (responses.get_action_result("RES-1"), responses.save_action_result, "BLOCK-JOB"),
        (responses.get_action_rollback("RB-1"), responses.save_action_rollback, "UNBLOCK-JOB"),
    ):
        save(record.model_copy(update={"details": {
            "responder_id": "fixture-responder",
            "cortex_result": {"cortex_job_id": job, "cortex_job_status": "Success", "secret": "omitted"},
        }}))
    expiry_store = InMemoryContainmentExpiryStore()
    due = BASE + timedelta(minutes=35)
    expiry_store.save_expiry(ContainmentExpiryRecord(
        expiry_id=containment_expiry_id(response_action_id="RACT-1"), incident_id="INC-A",
        proposed_action_id="PACT-1", response_action_id="RACT-1", rollback_action_type="unblock_ip",
        target=proposal.target, due_at=due, status="COMPLETED", attempt_count=1,
        created_at=BASE, updated_at=due, completed_at=due,
    ))
    client = client_for(responses, investigations=investigations, expiry_store=expiry_store)

    detail = client.get("/api/v1/investigations/INV-ALT-1/responses")
    run, = detail.json()["items"]
    assert run["policy_outcome"] == "AUTO_ALLOWED"
    assert run["policy_id"] == "SCOPED-FIXTURE"
    assert run["action_policy_version"] == 4
    assert run["approval_id"] is None
    assert run["result"]["cortex_job_id"] == "BLOCK-JOB"
    assert run["rollback"]["cortex_job_id"] == "UNBLOCK-JOB"
    assert run["restoration_status"] == "restored"
    assert "secret" not in detail.text and "omitted" not in detail.text
    assert client.get("/api/v1/investigations/INV-ALT-1").json()["response_plan"]["response_allowed"] is False
    report = client.get("/api/v1/incidents/INC-A/report").json()
    assert report["responses"] == [run]
    assert report["detections"]["related_detection_count"] == 2
    assert [revision["investigation_id"] for revision in report["investigation_revisions"]] == ["INV-ALT-1", "INV-ALT-2"]
