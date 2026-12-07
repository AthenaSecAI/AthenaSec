from types import SimpleNamespace as NS

from app.graph.nodes.propose_response import (
    make_response_proposal_node,
)
from app.schemas import (
    EvidenceRecord,
    ResponseActionProposal,
    StructuredResponseProposal,
)

IP = "203.0.113.42"


def make_state(verified=True):
    records = [
        EvidenceRecord(
            evidence_id="E001",
            source="alert",
            evidence_type="alert",
            content=f"source_ip={IP}; SSH failure",
        )
    ]

    for i in range(2, 42):
        records.append(EvidenceRecord(
            evidence_id=f"E{i:03d}",
            source="wazuh",
            evidence_type=(
                "authentication_history"
                if i < 22 else "source_network_context"
            ),
            content=f"source_ip={IP}; event={i}; " + "evidence " * 40,
        ))

    return {
        "alert": NS(metadata={"source_ip": IP}),
        "analysis": NS(
            classification="brute_force",
            confidence=0.99,
            summary="Repeated SSH failures. " * 1000,
        ),
        "analysis_verification": NS(verified=verified),
        "risk_assessment": NS(score=55, band="medium"),
        "evidence_records": records,
    }


def proposal(refs):
    return StructuredResponseProposal(
        summary="Temporary containment recommended",
        actions=[
            ResponseActionProposal(
                action_type="block_ip",
                target_type="ip",
                target=IP,
                duration_minutes=5,
                reason="Corroborated authentication failures",
                evidence_refs=refs,
            )
        ],
    )


def test_compact_context_preserves_corroboration():
    state = make_state()
    calls = []

    def proposer(context):
        calls.append(context)
        return proposal(["E001", "E002", "E022"])

    result = make_response_proposal_node(proposer)(state)

    assert len(calls) == 1
    assert len(calls[0]) < 6000
    assert "[E001]" in calls[0]
    assert "[E022]" in calls[0]
    assert "[E041]" not in calls[0]
    assert len(state["evidence_records"]) == 41
    assert result["response_proposal"].actions[0].target == IP


def test_omitted_evidence_cannot_be_cited():
    result = make_response_proposal_node(
        lambda _: proposal(["E041"])
    )(make_state())

    assert result["response_proposal"].actions == []
    assert result["status"] == "response_proposal_blocked"


def test_unverified_analysis_remains_blocked():
    def forbidden(_):
        raise AssertionError("Unverified analysis reached Qwen")

    result = make_response_proposal_node(
        forbidden
    )(make_state(verified=False))

    assert result["response_proposal"].actions == []


def test_model_can_still_choose_no_action():
    result = make_response_proposal_node(
        lambda _: StructuredResponseProposal(
            summary="Containment is not justified",
            actions=[],
        )
    )(make_state())

    assert result["response_proposal"].actions == []
