"""Security regression gates for proposal-only actions. No live Cortex calls."""
from datetime import datetime, timezone
import pytest

from app.schemas import (
    ActionRiskAssessmentRecord, ActionRiskContext,
    AnalysisVerificationResult, EvidenceRecord, ProposedActionRecord,
    ResponseActionProposal, SecurityAlertInput, StructuredResponseProposal,
)
from app.services.response.response_proposal import (
    validate_response_proposal, build_proposed_action_records,
)
from app.services.risk.action_risk_engine import assess_action_risk
from app.services.policy.action_policy_engine import evaluate_action_policy
from app.services.cortex.structured_cortex_executor import CortexStructuredActionExecutor

NOW = datetime(2026, 11, 19, tzinfo=timezone.utc)


def state():
    return {
        'alert': SecurityAlertInput(
            alert_id='A-1', source='wazuh', event_text='verified activity',
            metadata={'agent_id':'007','target_user':'analyst'},
        ),
        'analysis_verification': AnalysisVerificationResult(
            verified=True, classification_consistent=True,
            evidence_sufficient=True, checked_evidence_refs=['E001'],
            blocking_issues=[], warnings=[],
        ),
        'evidence_records': [EvidenceRecord(
            evidence_id='E001', source='wazuh', evidence_type='alert',
            content='agent_id=007; target_user=analyst; pid=4321; sha256=' + 'a'*64,
        )],
    }


CASES = [
    ('isolate_host', 'endpoint', '007', 30),
    ('suspend_user_session', 'account', 'analyst', 30),
    ('kill_process', 'other', '4321', None),
    ('quarantine_file', 'other', 'a'*64, None),
    ('reset_password', 'account', 'analyst', None),
]


def action_record(name, target_type, target, duration):
    proposal = StructuredResponseProposal(
        summary='Security action',
        actions=[ResponseActionProposal(
            action_type=name, target_type=target_type, target=target,
            duration_minutes=duration, reason='Evidence-backed action',
            evidence_refs=['E001'],
        )],
    )
    validate_response_proposal(proposal=proposal, state=state())
    return build_proposed_action_records(
        proposal=proposal, incident_id='INC-1', investigation_id='INV-1',
        proposed_at=NOW,
    )[0]


@pytest.mark.parametrize('name,target_type,target,duration', CASES)
def test_new_actions_are_grounded_and_require_human_approval(name, target_type, target, duration):
    proposal = action_record(name, target_type, target, duration)
    risk = assess_action_risk(
        proposed_action=proposal,
        context=ActionRiskContext(target_criticality='low'), assessed_at=NOW,
    )
    assert risk.requires_approval is True
    policy = evaluate_action_policy(proposed_action=proposal, action_risk=risk, decided_at=NOW)
    assert policy.outcome == 'APPROVAL_REQUIRED'


@pytest.mark.parametrize('name,target_type,target,duration', CASES)
def test_new_actions_cannot_execute_without_a_configured_responder(name, target_type, target, duration):
    proposal = action_record(name, target_type, target, duration)
    class MustNotCall:
        responder_id = 'existing-ip-only'
        def run_responder(self, **kwargs):
            raise AssertionError('Unconfigured responder was invoked')
    with pytest.raises(ValueError, match='not configured'):
        CortexStructuredActionExecutor(client=MustNotCall()).execute(proposal)


@pytest.mark.parametrize('name,target_type,target,duration', [
    ('isolate_host', 'endpoint', 'unseen-agent', 30),
    ('suspend_user_session', 'account', 'root', 30),
    ('kill_process', 'other', '42', None),
    ('quarantine_file', 'other', 'b'*64, None),
    ('reset_password', 'account', 'root', None),
])
def test_unsubstantiated_targets_rejected(name, target_type, target, duration):
    proposal = StructuredResponseProposal(summary='Action', actions=[ResponseActionProposal(
        action_type=name, target_type=target_type, target=target,
        duration_minutes=duration, reason='Unsubstantiated', evidence_refs=['E001'],
    )])
    with pytest.raises(ValueError, match='grounded'):
        validate_response_proposal(proposal=proposal, state=state())


@pytest.mark.parametrize('name,target_type,target,duration', [
    ('isolate_host','endpoint','007',241),
    ('suspend_user_session','account','analyst',61),
    ('kill_process','other','4321',10),
    ('quarantine_file','other','a'*64,10),
    ('reset_password','account','analyst',10),
])
def test_invalid_duration_rejected(name,target_type,target,duration):
    proposal = StructuredResponseProposal(summary='Action', actions=[ResponseActionProposal(
        action_type=name,target_type=target_type,target=target,duration_minutes=duration,
        reason='Evidence backed',evidence_refs=['E001'])])
    with pytest.raises(ValueError, match='duration'):
        validate_response_proposal(proposal=proposal, state=state())


def test_protected_endpoint_never_authorized():
    proposal = action_record('isolate_host','endpoint','007',30)
    risk = assess_action_risk(proposed_action=proposal, context=ActionRiskContext(protected_target=True), assessed_at=NOW)
    policy = evaluate_action_policy(proposed_action=proposal, action_risk=risk, decided_at=NOW)
    assert policy.outcome == 'NOT_ALLOWED'


def test_action_risk_fingerprint_mismatch_denied():
    proposal = action_record('kill_process','other','4321',None)
    risk = assess_action_risk(proposed_action=proposal, context=ActionRiskContext(), assessed_at=NOW)
    mismatch = risk.model_copy(update={'proposed_action_id':'PACT-SPOOFED'})
    assert evaluate_action_policy(proposed_action=proposal, action_risk=mismatch, decided_at=NOW).outcome == 'NOT_ALLOWED'
