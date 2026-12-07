import json
import os
from pathlib import Path
from unittest.mock import Mock
import pytest
import lab_isolation_controller as c
from lab_isolation_expiry import reconcile_expired

CID='a'*64
NET='athenasec-lab-private'
AID='PACT-LAB-42'
ACTION={'action':'isolate_host','action_id':AID,'agent_id':'001','target_type':'endpoint','target':'athenasec-endpoint-lab-v2','parameters':{'duration_minutes':1}}

@pytest.fixture
def fixture(tmp_path,monkeypatch):
    # Mock security predicates only, not action validation or state updates.
    monkeypatch.setattr(c,'_secure_dir',lambda p:None)
    monkeypatch.setattr(c,'_secure_file',lambda p:None)
    monkeypatch.setattr('lab_isolation_expiry._secure_dir',lambda p:None)
    monkeypatch.setattr('lab_isolation_expiry._secure_record',lambda p:None)
    allow=tmp_path/'allow.json'
    allow.write_text(json.dumps({'action_id':AID,'agent_id':'001','container':'athenasec-endpoint-lab-v2','network':NET,'duration_minutes':1}))
    state=tmp_path/'state'
    state.mkdir()
    online={'value':True}
    calls=[]
    def runner(cmd):
        calls.append(cmd)
        if cmd==['inspect','athenasec-endpoint-lab-v2']:
            return json.dumps([{'Id':CID,'Name':'/athenasec-endpoint-lab-v2','HostConfig':{'Privileged':False,'NetworkMode':NET},'NetworkSettings':{'Networks':{NET:{} } if online['value'] else {}}}])
        if cmd==['network','inspect',NET]:
            return json.dumps([{'Name':NET,'Driver':'bridge','Internal':True,'Scope':'local','Containers':{CID:{}}}])
        if cmd==['network','disconnect',NET,'athenasec-endpoint-lab-v2']:
            online['value']=False
            return ''
        if cmd==['network','connect',NET,'athenasec-endpoint-lab-v2']:
            online['value']=True
            return ''
        raise RuntimeError(str(cmd))
    return allow,state,online,calls,runner

def test_kill_switch_blocks(fixture):
    allow,state,online,calls,runner=fixture
    with pytest.raises(PermissionError):
        c.isolate(action=ACTION,allowlist=allow,state_dir=state,runner=runner,enabled=False)
    assert calls==[]

def test_exact_action_mismatch_blocks(fixture):
    allow,state,online,calls,runner=fixture
    wrong={**ACTION,'action_id':'PACT-OTHER'}
    with pytest.raises(PermissionError):
        c.isolate(action=wrong,allowlist=allow,state_dir=state,runner=runner,enabled=True)
    assert calls==[]

def test_real_state_transition_and_expiry(fixture,monkeypatch):
    allow,state,online,calls,runner=fixture
    receipt=c.isolate(action=ACTION,allowlist=allow,state_dir=state,runner=runner,enabled=True,now=100)
    assert receipt['status']=='ENDPOINT_VERIFIED'
    assert receipt['expires_at']==160
    assert not online['value']
    restored=reconcile_expired(state_dir=state,runner=runner,now=160)
    assert restored==[AID]
    assert online['value']
    assert json.loads((state/(AID+'.json')).read_text())['state']=='RESTORED'

def test_no_premature_recovery(fixture):
    allow,state,online,calls,runner=fixture
    c.isolate(action=ACTION,allowlist=allow,state_dir=state,runner=runner,enabled=True,now=100)
    assert reconcile_expired(state_dir=state,runner=runner,now=159)==[]
    assert not online['value']

def test_overlap_refused(fixture):
    allow,state,online,calls,runner=fixture
    c.isolate(action=ACTION,allowlist=allow,state_dir=state,runner=runner,enabled=True,now=100)
    with pytest.raises(PermissionError):
        c.isolate(action=ACTION,allowlist=allow,state_dir=state,runner=runner,enabled=True,now=101)

def test_no_default_bridge(fixture):
    allow,state,online,calls,runner=fixture
    data=json.loads(allow.read_text());data['network']='bridge';allow.write_text(json.dumps(data))
    with pytest.raises(PermissionError):
        c.isolate(action=ACTION,allowlist=allow,state_dir=state,runner=runner,enabled=True)
    assert not calls

def test_disconnection_verification_fails_and_restores(fixture):
    allow,state,online,calls,runner=fixture
    def bad_runner(cmd):
        if cmd[:2]==['network','disconnect']:
            calls.append(cmd)
            return ''
        return runner(cmd)
    with pytest.raises(RuntimeError,match='verification'):
        c.isolate(action=ACTION,allowlist=allow,state_dir=state,runner=bad_runner,enabled=True,now=100)
    assert online['value']
    assert json.loads((state/(AID+'.json')).read_text())['state']=='RESTORED'
