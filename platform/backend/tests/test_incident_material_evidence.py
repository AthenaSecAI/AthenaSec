from datetime import timedelta

from app.schemas import AttackPrediction, IncidentAlertRecord, SecurityAlertInput
from app.services.investigations.incident_correlator import authentication_attempt_summary, correlate_or_create_incident
from app.services.investigations.investigation_store import InMemoryInvestigationStore
from app.services.investigations.reassessment import material_change
from tests.test_investigation_list_stores import BASE


def authentication_record(number, **metadata):
    return IncidentAlertRecord(
        alert_id=f"wazuh:test-{number}", incident_id="INC-FIXTURE", source="wazuh",
        observed_at=BASE + timedelta(seconds=number),
        event_text=f"Independently recorded SSH authentication failure {number}",
        metadata={
            "rule_id": "5710", "rule_level": 7,
            "rule_groups": ["sshd", "authentication_failed"],
            "agent_id": "fixture-agent", "agent_ip": "192.0.2.2", "source_ip": "192.0.2.1",
            "target_user": "fixture-account", **metadata,
        },
    )


def test_rule_frequency_and_aggregate_do_not_add_authentication_attempts():
    individual = [authentication_record(number) for number in range(50)]
    aggregate = authentication_record(50, rule_id="5712", rule_frequency=50, failed_attempts=50)
    result = authentication_attempt_summary([*individual, individual[0], aggregate])

    assert result["confirmed_individual_events"] == 50
    assert result["aggregate_records"] == 1
    assert result["largest_reported_aggregate"] is None
    assert result["certainty"] == "overlap_unknown"


def test_reassessment_requires_material_change_in_supported_evidence():
    anchor = authentication_record(0)
    events = [authentication_record(number) for number in range(1, 10)]
    aggregate = authentication_record(10, rule_id="5712", rule_frequency=500, failed_attempts=500)
    assert material_change(anchor, aggregate, [anchor, *events, aggregate]) is None

    additional = authentication_record(11)
    assert material_change(anchor, additional, [anchor, *events, aggregate, additional]) == (
        "At least ten additional independently recorded authentication failures"
    )
    late_new_account = authentication_record(-1, target_user="new-account")
    assert material_change(anchor, late_new_account, [anchor, late_new_account]) == "New affected account"


def test_local_privilege_events_require_the_same_host_and_account():
    store = InMemoryInvestigationStore()
    prediction = AttackPrediction(classification="privilege_misuse", confidence=0.9, model_version="fixture")

    def event(number, account="analyst-test", host="fixture-host"):
        return correlate_or_create_incident(
            store=store, prediction=prediction, require_scope=True,
            alert=SecurityAlertInput(
                alert_id=f"wazuh:privilege-{number}", source="wazuh", event_text="Privilege activity attempted",
                metadata={
                    "timestamp": (BASE + timedelta(seconds=number)).isoformat(),
                    "agent_id": "001", "agent_name": host, "source_user": account,
                    "rule_id": "5401", "rule_groups": ["sudo"], "command": "example-operation",
                },
            ),
        )

    initial = event(1)
    assert event(2).incident.incident_id == initial.incident.incident_id
    assert event(2).duplicate_alert
    assert event(3, account="other-account").created_new_incident
    assert event(4, host="other-host").created_new_incident
    assert event(901).incident.incident_id == initial.incident.incident_id
    assert event(902).created_new_incident
