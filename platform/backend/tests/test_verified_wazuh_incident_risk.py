from types import SimpleNamespace

from app.graph.nodes.risk import build_risk_context
from app.schemas import EvidenceRecord, SecurityAlertInput


def test_distinct_verified_root_failures():
    records = [
        EvidenceRecord(
            evidence_id=f"E{i:03d}",
            source="wazuh",
            evidence_type="authentication_history",
            content=(
                f"wazuh_alert_id={i}; "
                "rule_groups=sshd,authentication_failed; "
                "source_ip=198.18.0.10; "
                "target_user=root"
            ),
        )
        for i in range(20)
    ]
    state = {
        "alert": SecurityAlertInput(
            alert_id="wazuh:test",
            source="wazuh",
            event_text="Root authentication failures",
            metadata={
                "source_ip": "198.18.0.10",
                "failed_attempts": 8,
            },
        ),
        "analysis": SimpleNamespace(classification="brute_force"),
        "evidence_records": records,
    }

    context = build_risk_context(state)
    assert context.failed_attempts == 20
    assert context.privileged_target is True


def test_unrelated_source_is_excluded():
    record = EvidenceRecord(
        evidence_id="E001",
        source="wazuh",
        evidence_type="authentication_history",
        content=(
            "wazuh_alert_id=1; "
            "rule_groups=authentication_failed; "
            "source_ip=198.18.0.99; "
            "target_user=root"
        ),
    )
    state = {
        "alert": SecurityAlertInput(
            alert_id="wazuh:test2",
            source="wazuh",
            event_text="SSH failures",
            metadata={
                "source_ip": "198.18.0.10",
                "failed_attempts": 8,
            },
        ),
        "analysis": SimpleNamespace(classification="brute_force"),
        "evidence_records": [record],
    }

    context = build_risk_context(state)
    assert context.failed_attempts == 8
    assert context.privileged_target is False
