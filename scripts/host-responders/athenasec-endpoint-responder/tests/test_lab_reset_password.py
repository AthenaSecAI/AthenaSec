import json
import os
from types import SimpleNamespace
import pytest
from lab_reset_password import execute_reset_password, verify_reset_password

@pytest.fixture
def lab(tmp_path, monkeypatch):
    allow = tmp_path/'allow.json'
    action = {'action':'reset_password', 'target_type':'account', 'target':'athenasec-lab-test',
              'action_id':'PACT-LAB-ROTATE-1', 'agent_id':'001','parameters':{}}
    allow.write_text(json.dumps({'account':action['target'], 'action_id':action['action_id'], 'agent_id':'001'}))
    allow.chmod(0o600)
    store=tmp_path/'store'; store.mkdir(); store.chmod(0o700)
    shadow={'value':'$6$originalhash'}
    calls=[]
    def run(cmd, **kw):
        calls.append((cmd, kw))
        if cmd[0]=='/usr/bin/getent':
            return SimpleNamespace(stdout=f'athenasec-lab-test:{shadow["value"]}:20000:0:99999:7:::\n')
        if cmd[0]=='/usr/bin/openssl':
            return SimpleNamespace(stdout='$6$newhash\n')
        if cmd[0]=='/usr/sbin/chpasswd':
            shadow['value']=kw['input'].split(':',1)[1].strip()
            return SimpleNamespace(stdout='')
        raise AssertionError(cmd)
    user=lambda name: SimpleNamespace(pw_uid=1500)
    monkeypatch.delenv('AUTONOMOUS_RESPONSE_ENABLED',raising=False)
    monkeypatch.delenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED',raising=False)
    return action,allow,store,user,run,shadow,calls

def call(fn,lab, action=None):
    a,allow,store,user,run,*_=lab
    return fn(action or a,allowlist=allow,store=store,get_user=user,run=run)

def test_disabled_by_default(lab):
    with pytest.raises(PermissionError,match='disabled'): call(execute_reset_password,lab)
    assert lab[-1]==[]

def test_exact_account_and_verified_hash(lab, monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    result=call(execute_reset_password,lab)
    assert result['status']=='EXECUTED_UNVERIFIED'
    assert call(verify_reset_password,lab)
    assert lab[2].joinpath('PACT-LAB-ROTATE-1.credential').stat().st_mode & 0o777 == 0o600
    assert 'newhash' not in str(result)
    with pytest.raises(PermissionError,match='Already rotated'): call(execute_reset_password,lab)

def test_wrong_agent_fail_closed(lab,monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    with pytest.raises(PermissionError,match='allowlisted'):
        call(execute_reset_password,lab,{**lab[0], 'agent_id':'002'})
    assert lab[-1]==[]

def test_protected_user_denied(lab, monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    user=lambda name: SimpleNamespace(pw_uid=0)
    with pytest.raises(PermissionError,match='Protected'):
        execute_reset_password(lab[0],allowlist=lab[1],store=lab[2],get_user=user,run=lab[4])
    assert lab[-1]==[]

def test_tampered_state_fails_verification(lab,monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    call(execute_reset_password,lab)
    state=lab[2]/'PACT-LAB-ROTATE-1.json'
    data=json.loads(state.read_text()); data['account']='root'; state.write_text(json.dumps(data))
    with pytest.raises(PermissionError,match='identity mismatch'): call(verify_reset_password,lab)

def test_rollback_requires_exact_new_hash(lab, monkeypatch):
    from lab_reset_password import rollback_reset_password
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    call(execute_reset_password,lab)
    lab[-2]['value']='$6$unexpected-change'
    with pytest.raises(PermissionError,match='changed'):
        call(rollback_reset_password,lab)
    lab[-2]['value']='$6$newhash'
    assert call(rollback_reset_password,lab)['status']=='ROLLBACK_VERIFIED'
    assert lab[-2]['value']=='$6$originalhash'
    assert not call(verify_reset_password,lab)
