from app.schemas import (
    AlertAnalysis,
    EvidenceRecord,
    SecurityAlertInput,
)
from app.graph.nodes.risk import build_risk_context
from app.services.risk.risk_engine import calculate_risk


def analysis():
    return AlertAnalysis(
        classification="brute_force",
        confidence=0.95,
        severity_assessment="high",
        summary="Repeated failed SSH authentication",
        evidence_refs=["E001"],
        uncertainties=[],
        recommended_investigation_steps=[],
        recommended_response_actions=[],
        requested_evidence=[],
        needs_more_evidence=False,
    )


def state(source="198.18.0.10", count=20):
    records = [
        EvidenceRecord(
            evidence_id=f"E{i+1:03d}",
            source="wazuh",
            evidence_type="authentication_history",
            content=(
                f"wazuh_alert_id=real-{i}; "
                "rule_id=5716; "
                "rule_groups=syslog,sshd,authentication_failed; "
                f"source_ip={source}; "
                "target_user=root; "
                f"full_log=Failed publickey for root from {source} "
                f"port {50000+i} ssh2"
            ),
        )
        for i in range(count)
    ]
    return {
        "alert": SecurityAlertInput(
            alert_id="test-ssh",
            source="wazuh",
            event_text="Multiple authentication failures",
            metadata={
                "source_ip": "198.18.0.10",
                "failed_attempts": 8,
                "privileged_target": True,
                "asset_criticality": "medium",
            },
        ),
        "analysis": analysis(),
        "evidence_records": records,
    }


def test_verified_authentication_volume_contributes_to_risk():
    context = build_risk_context(state())
    assert context.failed_attempts >= 20

    risk = calculate_risk(analysis(), context)
    assert risk.score >= 70


def test_unrelated_source_does_not_increase_risk():
    context = build_risk_context(state(source="198.18.0.99"))
    assert context.failed_attempts == 8


def test_no_evidence_preserves_original_count():
    context = build_risk_context(state(count=0))
    assert context.failed_attempts == 8
