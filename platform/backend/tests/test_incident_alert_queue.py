from datetime import timedelta

from app.schemas import IncidentAlertRecord
from app.services.investigations.investigation_store import InMemoryInvestigationStore
from app.services.storage.incident_response_store import InMemoryIncidentResponseStore
from tests.test_investigation_list_stores import BASE, seed
from tests.test_responses_route import client_for


def test_queue_groups_related_alerts_by_latest_detection_and_resolves_links():
    investigations = seed(InMemoryInvestigationStore())
    investigations.save_incident_alert(IncidentAlertRecord(
        alert_id="ALT-LATE", incident_id="INC-A", source="wazuh",
        event_text="Related detection", observed_at=BASE,
    ))
    client = client_for(InMemoryIncidentResponseStore(), investigations=investigations)
    endpoint = "/api/v1/alerts"
    query = {"group_by_incident": True, "include_low_priority": True, "limit": 1}

    first = client.get(endpoint, params=query).json()
    assert first["total"] == 2
    assert first["queue_counts"] == {"open": 2, "closed": 0, "all": 2}
    item, = first["items"]
    assert item["incident_id"] == "INC-A"
    assert item["detection_count"] == 3
    assert item["first_detected_at"] == (BASE - timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
    assert item["last_detected_at"] == BASE.isoformat().replace("+00:00", "Z")
    assert client.get(endpoint, params={**query, "cursor": first["next_cursor"]}).json()["items"][0]["incident_id"] == "INC-B"

    oldest = client.get(endpoint, params={**query, "order": "oldest"}).json()
    assert oldest["items"][0]["incident_id"] == "INC-B"
    assert client.get(endpoint, params={
        **query, "order": "oldest", "cursor": oldest["next_cursor"],
    }).json()["items"][0]["incident_id"] == "INC-A"
    assert client.get(endpoint, params={"group_by_incident": True}).json()["total"] == 1
    assert client.get(endpoint, params={
        **query, "search": "ALT-1", "analyst_status": "open", "risk_band": "high",
    }).json()["total"] == 1

    investigation = client.get("/api/v1/investigations/ALT-LATE").json()
    assert investigation["investigation_id"] == "INV-ALT-2"
    related = client.get("/api/v1/alerts/ALT-LATE").json()
    assert related["alert_id"] == "ALT-LATE"
    assert related["normalized_event"] == "Related detection"
