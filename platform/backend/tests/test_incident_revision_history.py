from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from app.schemas import IncidentAlertRecord, IncidentCaseRecord
from app.services.investigations.investigation_store import InMemoryInvestigationStore, SQLiteInvestigationStore
from app.services.storage.incident_response_store import InMemoryIncidentResponseStore
from tests.test_investigation_list_stores import BASE, seed
from tests.test_responses_route import client_for
from tests.test_wazuh_incident_runtime import make_raw_alert, make_runtime, submit


def test_late_matching_success_records_a_revision_without_inflating_attempts():
    from app.services.investigations.incident_correlator import authentication_attempt_summary

    client, graph, classifier, store, _ = make_runtime()
    first = submit(client, make_raw_alert(alert_id="failure-anchor", minute=3)).json()
    classifier.classification = "benign"
    success = make_raw_alert(alert_id="late-success", minute=2)
    success["rule"] = {"id": "5715", "level": 3, "groups": ["sshd", "authentication_success"]}
    success["full_log"] = "Accepted publickey for root"

    second_response = submit(client, success)
    assert second_response.status_code == 200, second_response.text
    second = second_response.json()
    assert second["incident_id"] == first["incident_id"]
    assert second["investigation_id"] != first["investigation_id"]
    revisions = store.list_incident_investigations(first["incident_id"])
    assert revisions[-1].previous_investigation_id == first["investigation_id"]
    assert revisions[-1].revision_reason == "A matching successful SSH authentication was recorded"
    assert set(revisions[-1].evidence_alert_ids) == {"wazuh:failure-anchor", "wazuh:late-success"}
    assert graph.last_state["correlated_evidence"][0].alert_id == "wazuh:late-success"
    assert store.get(first["alert_id"]).original_wazuh_event == first["original_wazuh_event"]
    evidence = authentication_attempt_summary(store.list_incident_alerts(first["incident_id"]))
    assert evidence["confirmed_individual_events"] == 0 and evidence["aggregate_records"] == 1
    assert submit(client, success).json()["investigation_id"] == second["investigation_id"]
    repeat = {**success, "id": "success-repeat"}
    assert submit(client, repeat).json()["status"] == "correlated"
    assert graph.calls == 2
    unrelated = {**success, "id": "different-account", "data": {**success["data"], "dstuser": "other"}}
    assert submit(client, unrelated).json()["incident_id"] is None


@pytest.mark.parametrize("persistent", [False, True])
def test_report_versions_are_explicit_concurrent_and_immutable(tmp_path, persistent):
    path = tmp_path / "history.sqlite"
    investigations = seed(SQLiteInvestigationStore(path) if persistent else InMemoryInvestigationStore())
    responses = InMemoryIncidentResponseStore()
    client = client_for(responses, investigations=investigations)
    route = "/api/v1/incidents/INC-A/report/versions"
    assert client.get(route).json() == []
    assert client_for(responses, authenticated=False, investigations=investigations).post(route).status_code == 401

    with ThreadPoolExecutor(max_workers=3) as pool:
        snapshots = list(pool.map(lambda _: client.post(route).json(), range(3)))
    assert [item["version"] for item in snapshots] == [1, 1, 1]
    investigations.save_incident_alert(IncidentAlertRecord(
        alert_id="late", incident_id="INC-A", source="wazuh",
        event_text="Late evidence", observed_at=BASE - timedelta(minutes=31),
    ))
    assert client.post(route).json()["version"] == 2
    if persistent:
        client = client_for(responses, investigations=SQLiteInvestigationStore(path))
    assert [item["version"] for item in client.get(route).json()] == [2, 1]
    assert client.get(route + "/1").json() == snapshots[0]
    assert client.get(route + "/2").json()["report"]["detections"]["related_detection_count"] == 3
    assert client.get(route + "/3").status_code == 404


def test_grouped_dashboard_counts_distinct_incidents_and_active_case_precedence(monkeypatch):
    monkeypatch.setattr("app.services.dashboard.dashboard_summary.utc_now", lambda: BASE)
    responses = InMemoryIncidentResponseStore()
    for case_id, incident, status in [("1", "INC-A", "open"), ("2", "INC-A", "closed"), ("3", "INC-B", "closed")]:
        responses.save_incident_case(IncidentCaseRecord(
            case_id=case_id, incident_id=incident, status=status, reason="Fixture",
            created_at=BASE - timedelta(hours=1), updated_at=BASE,
        ))
    client = client_for(responses)
    body = client.get("/api/v1/dashboard/summary?group_by_incident=true").json()
    assert body["alerts"]["total"] == 2
    assert sum(bucket["alerts"] for bucket in body["series"]) == 2
    assert body["cases"] == {"active": 1, "opened_in_window": 2, "by_status": {"closed": 1, "open": 1}}
    assert client.get("/api/v1/dashboard/summary").json()["alerts"]["total"] == 3
