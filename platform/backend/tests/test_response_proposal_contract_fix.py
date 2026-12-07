import pytest
from types import SimpleNamespace as NS
from pydantic import ValidationError
from langchain_core.exceptions import OutputParserException

from app.llm import (
    evidence_bound_response_schema,
    propose_security_response,
)
from app.graph.nodes.propose_response import make_response_proposal_node


def action(refs):
    return dict(
        action_type="block_ip",
        target_type="ip",
        target="198.18.0.10",
        duration_minutes=5,
        reason="Corroborated SSH brute-force activity",
        evidence_refs=refs,
    )


@pytest.mark.parametrize("refs", [
    ["E033: network observation"],
    ["E999"],
    ["E033, E001"],
])
def test_decorated_or_untrusted_refs_rejected(refs):
    schema = evidence_bound_response_schema(["E001", "E033"])
    with pytest.raises(ValidationError):
        schema(summary="Contain attacker", actions=[action(refs)])


def test_exact_refs_accepted():
    schema = evidence_bound_response_schema(["E001", "E033"])
    result = schema(
        summary="Contain attacker",
        actions=[action(["E001", "E033"])],
    )
    assert result.actions[0].evidence_refs == ["E001", "E033"]


def test_qwen_corrects_invalid_refs(monkeypatch):
    import app.llm as llm

    calls = []

    class FakeModel:
        def __init__(self, **kwargs):
            pass

        def with_structured_output(self, schema, method):
            assert method == "json_schema"
            self.schema = schema
            return self

        def invoke(self, messages):
            calls.append(messages)
            refs = (
                ["E033: network observation"]
                if len(calls) == 1 else ["E033"]
            )
            return self.schema(
                summary="Contain attacker",
                actions=[action(refs)],
            )

    monkeypatch.setattr(llm, "ChatOllama", FakeModel)

    result = propose_security_response(
        "[E033] type=source_network_context; "
        "source=wazuh; content=source_ip=198.18.0.10"
    )

    assert len(calls) == 2
    assert result.actions[0].evidence_refs == ["E033"]


def test_parser_failure_never_generates_action():
    state = dict(
        analysis_verification=NS(verified=True),
        analysis=NS(
            classification="brute_force",
            confidence=0.99,
            summary="Repeated SSH failures",
        ),
        risk_assessment=NS(score=70, band="high"),
        alert=NS(metadata={"source_ip": "198.18.0.10"}),
        evidence_records=[],
    )

    def invalid(_):
        raise OutputParserException("Invalid Qwen output")

    result = make_response_proposal_node(invalid)(state)

    assert result["status"] == "response_proposal_blocked"
    assert result["response_proposal"].actions == []

def test_retry_missing_block_duration():
    from types import SimpleNamespace as NS
    from app.schemas import (
        EvidenceRecord,
        ResponseActionProposal,
        StructuredResponseProposal,
    )

    calls = []

    def proposer(context):
        calls.append(context)
        return StructuredResponseProposal(
            summary="Contain verified SSH brute-force source",
            actions=[
                ResponseActionProposal(
                    action_type="block_ip",
                    target_type="ip",
                    target="198.18.0.10",
                    duration_minutes=None if len(calls) == 1 else 5,
                    reason="Repeated verified SSH authentication failures",
                    evidence_refs=["E001"],
                )
            ],
        )

    state = {
        "alert": NS(metadata={"source_ip": "198.18.0.10"}),
        "analysis": NS(
            classification="brute_force",
            confidence=0.99,
            summary="Repeated SSH authentication failures",
        ),
        "risk_assessment": NS(score=70, band="high"),
        "analysis_verification": NS(verified=True),
        "evidence_records": [
            EvidenceRecord(
                evidence_id="E001",
                source="wazuh",
                evidence_type="authentication_history",
                content="source_ip=198.18.0.10; repeated SSH failures",
            )
        ],
    }

    result = make_response_proposal_node(proposer)(state)

    assert len(calls) == 2
    assert result["status"] == "response_proposed"
    assert result["response_proposal"].actions[0].duration_minutes == 5
    assert "duration_minutes" in calls[1]


def test_repeated_invalid_duration_fails_closed():
    from types import SimpleNamespace as NS
    from app.schemas import (
        EvidenceRecord,
        ResponseActionProposal,
        StructuredResponseProposal,
    )

    calls = []

    def proposer(context):
        calls.append(context)
        return StructuredResponseProposal(
            summary="Attempted block",
            actions=[
                ResponseActionProposal(
                    action_type="block_ip",
                    target_type="ip",
                    target="198.18.0.10",
                    duration_minutes=None,
                    reason="Repeated SSH failures",
                    evidence_refs=["E001"],
                )
            ],
        )

    state = {
        "alert": NS(metadata={"source_ip": "198.18.0.10"}),
        "analysis": NS(
            classification="brute_force",
            confidence=0.99,
            summary="Repeated SSH failures",
        ),
        "risk_assessment": NS(score=70, band="high"),
        "analysis_verification": NS(verified=True),
        "evidence_records": [
            EvidenceRecord(
                evidence_id="E001",
                source="wazuh",
                evidence_type="authentication_history",
                content="source_ip=198.18.0.10",
            )
        ],
    }

    result = make_response_proposal_node(proposer)(state)

    assert len(calls) == 2
    assert result["status"] == "response_proposal_blocked"
    assert result["response_proposal"].actions == []
