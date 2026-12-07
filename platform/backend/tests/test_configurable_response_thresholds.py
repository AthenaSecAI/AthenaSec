"""Bounded automatic IP containment and administrator threshold boundaries."""
from datetime import datetime, timezone

import pytest

from app.schemas import ActionPolicyContent, ProposedActionRecord, ActionRiskAssessmentRecord
from app.services.policy.action_catalogue import default_action_policy, validate_action_policy, TIER2_CAPS
from app.services.policy.action_policy_engine import evaluate_action_policy

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)
TARGET = '192.0.2.100'


def policy(mode='automatic', floor=50, scope=True):
    data = default_action_policy().model_dump()
    data['authorized_block_targets'] = [TARGET] if scope else None
    rule = next(x for x in data['whitelist'] if x['action'] == 'block_ip')
    rule['mode'] = mode
    rule['limits'].update(min_risk=floor, default_minutes=5)
    return ActionPolicyContent.model_validate(data)


def decision(*, admin=None, incident=50, score=10, duration=5, target=TARGET,
             reversible=True, protected=False, blast='single', approval=False,
             action_type='block_ip', target_type='ip', rollback='unblock_ip',
             parameters=None):
    a = ProposedActionRecord(proposed_action_id='P1', incident_id='I1', investigation_id='V1',
        action_type=action_type, target_type=target_type, target=target,
        parameters={'duration_minutes': duration} if parameters is None else parameters,
        reversible=reversible, rollback_action_type=rollback, rollback_parameters={},
        reason='Verified fixture', proposed_at=NOW)
    r = ActionRiskAssessmentRecord(action_risk_id='R1', proposed_action_id='P1',
        score=score, band='low', blast_radius=blast, reversible=reversible,
        protected_target=protected, requires_approval=approval, reasons=[], assessed_at=NOW)
    return evaluate_action_policy(proposed_action=a, action_risk=r, decided_at=NOW,
        admin_policy=admin if admin is not None else policy(), incident_risk=incident)


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch):
    monkeypatch.delenv('ATHENASEC_CORTEX_BOUND_TEST_TARGET', raising=False)
    monkeypatch.delenv('ATHENASEC_REQUIRED_NEVER_BLOCK', raising=False)


def test_new_floors_and_valid_automatic_policy():
    assert {k: v.min_risk for k,v in TIER2_CAPS.items()} == {
        'block_ip':50, 'lock_account':65, 'suspend_user_session':65,
        'kill_process':70, 'quarantine_file':65, 'reset_password':70, 'isolate_host':75}
    assert validate_action_policy(policy()) == []
    assert validate_action_policy(policy(floor=49))
    assert validate_action_policy(policy(scope=False))


@pytest.mark.parametrize('incident,expected', [(49,'NOT_ALLOWED'),(50,'AUTO_ALLOWED'),(55,'AUTO_ALLOWED'),(100,'AUTO_ALLOWED'),(None,'NOT_ALLOWED')])
def test_incident_boundaries(incident, expected):
    assert decision(incident=incident).outcome == expected


@pytest.mark.parametrize('score,expected', [(24,'AUTO_ALLOWED'),(25,'APPROVAL_REQUIRED'),(49,'APPROVAL_REQUIRED'),(50,'APPROVAL_REQUIRED')])
def test_action_risk_boundaries(score, expected):
    assert decision(score=score).outcome == expected


@pytest.mark.parametrize('duration,expected', [(1,'AUTO_ALLOWED'),(5,'AUTO_ALLOWED'),(6,'APPROVAL_REQUIRED'),(1441,'NOT_ALLOWED'),(None,'NOT_ALLOWED'),(True,'NOT_ALLOWED')])
def test_duration_boundaries(duration, expected):
    assert decision(duration=duration).outcome == expected


def test_operator_can_raise_floor_or_require_approval():
    assert decision(admin=policy(floor=60), incident=55).outcome == 'NOT_ALLOWED'
    assert decision(admin=policy(mode='approval'), incident=55).outcome == 'APPROVAL_REQUIRED'


def test_protection_scope_and_integrity():
    assert decision(protected=True).outcome == 'NOT_ALLOWED'
    assert decision(target='192.0.2.101').outcome == 'NOT_ALLOWED'
    assert decision(admin=policy(scope=False)).outcome == 'NOT_ALLOWED'
    assert decision(reversible=False).outcome == 'NOT_ALLOWED'
    assert decision(rollback=None).outcome == 'NOT_ALLOWED'
    assert decision(target_type='network').outcome == 'NOT_ALLOWED'
    assert decision(parameters={'duration_minutes':5,'extra':True}).outcome == 'NOT_ALLOWED'
    assert decision(approval=True).outcome == 'APPROVAL_REQUIRED'
    assert decision(blast='limited').outcome == 'APPROVAL_REQUIRED'


def test_sensitive_action_cannot_be_made_automatic():
    p = policy()
    data = p.model_dump()
    data['whitelist'].append({'action':'lock_account','mode':'automatic', 'limits':{'approver':'soc_lead','window_minutes':15,'min_risk':65}})
    bad = ActionPolicyContent.model_validate(data)
    assert validate_action_policy(bad)
    assert decision(admin=bad, action_type='lock_account',target_type='account',target='fixture',incident=75,parameters={},rollback='unlock_account').outcome != 'AUTO_ALLOWED'


def test_installed_binding_and_protection_remain_authoritative(monkeypatch):
    monkeypatch.setenv("ATHENASEC_CORTEX_BOUND_TEST_TARGET", "192.0.2.101")
    assert decision().outcome == "NOT_ALLOWED"
    monkeypatch.delenv("ATHENASEC_CORTEX_BOUND_TEST_TARGET")
    p = policy()
    p.never_block.append(p.never_block[0].model_copy(update={"value":TARGET}))
    assert decision(admin=p).outcome == "NOT_ALLOWED"


def test_disabled_and_blacklisted_actions_are_denied():
    p = policy()
    next(e for e in p.whitelist if e.action == "block_ip").enabled = False
    assert decision(admin=p).outcome == "NOT_ALLOWED"
    data = policy().model_dump()
    data['whitelist'] = [e for e in data['whitelist'] if e['action'] != 'block_ip']
    data['blacklist'].append({'action':'block_ip'})
    assert decision(admin=ActionPolicyContent.model_validate(data)).outcome == "NOT_ALLOWED"
