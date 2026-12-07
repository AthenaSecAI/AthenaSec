from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path

import pytest

from app.schemas import AttackPrediction
from app.services.investigations.incident_correlator import (
    correlate_or_create_incident,
    wazuh_event_scope,
)
from app.services.investigations.incident_report import summarize_detections
from app.services.investigations.investigation_store import (
    InMemoryInvestigationStore,
    PostgresInvestigationStore,
)
from app.tools.wazuh_alert_parser import parse_wazuh_alert


def packet(*, fields="", data=None):
    return parse_wazuh_alert({
        "id": "packet",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "rule": {"id": "example", "groups": ["athenasec_network"]},
        "agent": {"id": "sensor"},
        "data": data or {},
        "full_log": (
            "kernel: ATHENASEC_NET IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2 "
            "PROTO=TCP SPT=50000 DPT=2222 LEN=60 ID=42 SYN " + fields
        ),
    })


def test_packet_fallback_and_conflict_provenance():
    clean = packet(data={"srcip": "192.0.2.1"})
    assert clean.metadata["destination_ip"] == "192.0.2.2"
    assert clean.metadata["destination_port"] == "2222"
    assert clean.metadata["agent_ip"] is None
    assert wazuh_event_scope(clean.metadata) == (
        "wazuh_network_observation", "192.0.2.1", "192.0.2.2", "tcp", "2222",
        "sensor", "",
    )

    conflicting = packet(data={"dstip": "192.0.2.3"})
    assert conflicting.metadata["destination_ip"] == "192.0.2.3"
    assert conflicting.metadata["normalization_conflicts"] == ["destination_ip"]
    assert wazuh_event_scope(conflicting.metadata) is None

    duplicate = packet(fields="DPT=22")
    assert duplicate.metadata["normalization_conflicts"] == ["duplicate_packet_field:DPT"]
    assert wazuh_event_scope(duplicate.metadata) is None


@pytest.mark.parametrize("postgres", [False, True], ids=["memory", "postgres"])
def test_replay_preserves_real_records_and_does_not_infer_an_exact_attempt_count(postgres):
    fixture = Path(__file__).resolve().parents[2] / "replay-43.json"
    if not fixture.exists():
        pytest.skip("Archived, unmodified acceptance fixture is unavailable.")
    records = json.loads(fixture.read_text())
    if postgres:
        database = os.getenv("ATHENASEC_TEST_DATABASE_URL")
        if not database:
            pytest.skip("Disposable PostgreSQL fixture is unavailable.")
        store = PostgresInvestigationStore(database)
    else:
        store = InMemoryInvestigationStore()
    incidents = {}
    results = []
    for raw in reversed(records):
        alert = parse_wazuh_alert(raw)
        packet_event = alert.metadata.get("network_observation")
        prediction = AttackPrediction(
            classification="unknown" if packet_event else "brute_force",
            confidence=0.9,
            model_version="replay-fixture",
        )

        def ingest():
            return correlate_or_create_incident(
                alert=alert, prediction=prediction, store=store,
                original_event=raw, require_scope=True,
            )

        if postgres:
            with store.atomic_correlation():
                outcome = ingest()
            with store.atomic_correlation():
                assert ingest().duplicate_alert
        else:
            outcome = ingest()
            assert ingest().duplicate_alert
        results.append(outcome.alert.alert_id)
        incidents.setdefault(bool(packet_event), set()).add(outcome.incident.incident_id)
    assert len(set(results)) == 43
    packet_incident, = incidents[True]
    auth_incident, = incidents[False]
    assert packet_incident != auth_incident
    packet_records = store.list_incident_alerts(packet_incident)
    auth_records = store.list_incident_alerts(auth_incident)
    assert {row.metadata["original_wazuh_event"]["id"] for row in packet_records + auth_records} == {
        row["id"] for row in records
    }
    packet_summary = summarize_detections(packet_records)
    assert packet_summary["related_detection_count"] == 42
    assert packet_summary["logical_network_observation_count"] == 14
    assert packet_summary["authentication_attempts"] is None
    auth_summary = summarize_detections(auth_records)
    assert auth_summary["target_accounts"]
    assert auth_summary["authentication_attempts"]["largest_rule_reported_frequency"] == 8
    assert auth_summary["authentication_attempts"]["confirmed_individual_events"] == 0
    assert auth_summary["authentication_attempts"]["certainty"] == "overlap_unknown"


def test_concurrent_qualifying_outcomes_create_one_postgres_case():
    from app.services.response.structured_response_runtime import ensure_structured_incident_case
    from app.services.storage.incident_response_store import PostgresIncidentResponseStore

    database = os.getenv("ATHENASEC_TEST_DATABASE_URL")
    if not database:
        pytest.skip("Disposable PostgreSQL fixture is unavailable.")
    store = PostgresIncidentResponseStore(database)
    incident_id = "INC-MIXED-REPLAY-CONCURRENCY"

    def create(index):
        return ensure_structured_incident_case(
            store=store,
            incident_id=incident_id,
            investigation_id=f"INV-{index}",
            policy_decision_id=None,
            now=datetime.now(timezone.utc),
            reason="Concurrent test outcome",
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(create, range(8)))
    case, = store.list_incident_cases(incident_id)
    assert all(outcome == case for outcome in outcomes)


def test_provisional_ssh_classification_progresses_only_for_matching_account():
    store = InMemoryInvestigationStore()

    def submit(alert_id, classification, account):
        raw = {
            "id": alert_id,
            "timestamp": "2026-01-01T00:00:00+00:00",
            "rule": {"groups": ["sshd", "authentication_failed"]},
            "agent": {"id": "source-sensor", "name": "observing-agent", "ip": "192.0.2.8"},
            "decoder": {"name": "sshd"},
            "predecoder": {"hostname": "auth-service"},
            "full_log": f"sshd[9]: Failed password for {account} from 192.0.2.1 port 50000 ssh2",
            "data": {"srcip": "192.0.2.1", "srcuser": account},
        }
        return correlate_or_create_incident(
            alert=parse_wazuh_alert(raw),
            prediction=AttackPrediction(classification=classification, confidence=0.8, model_version="test"),
            store=store, require_scope=True,
        )

    provisional = submit("provisional", "unknown", "first-account")
    unrelated = submit("unrelated", "brute_force", "other-account")
    confirmed = submit("confirmed", "brute_force", "first-account")
    late = submit("late-provisional", "unknown", "first-account")
    assert provisional.incident.incident_id == confirmed.incident.incident_id == late.incident.incident_id
    assert unrelated.incident.incident_id != confirmed.incident.incident_id
    assert "provisional_ssh_classification_progressed" in confirmed.correlation_reasons
    assert confirmed.profile.classification == late.profile.classification == "brute_force"
    assert late.alert.metadata["event_ml_prediction"]["classification"] == "unknown"
    assert late.alert.metadata["destination_ip"] is None
