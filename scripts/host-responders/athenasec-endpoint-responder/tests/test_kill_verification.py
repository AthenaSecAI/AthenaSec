import io
import json
import os
from pathlib import Path
from unittest.mock import patch
import pytest
import lab_kill_process
import agent_receiver

ACT = {'action':'kill_process','action_id':'PACT-LAB-01','agent_id':'001','target_type':'process','target':'2345','parameters':{}}

def test_verify_disabled_fails_closed(monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED', 'false')
    with pytest.raises(PermissionError):
        lab_kill_process.verify_kill_process(ACT)

def test_verification_checks_exact_identity(monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    with patch.object(lab_kill_process,'_trusted_allowlist',return_value={'pid':2345,'agent_id':'001','approved_action_id':'PACT-LAB-01','starttime':'100'}), patch.object(Path,'read_text',side_effect=FileNotFoundError):
        assert lab_kill_process.verify_kill_process(ACT) is True
        with pytest.raises(PermissionError):
            lab_kill_process.verify_kill_process({**ACT,'target':'9999'})

def test_process_still_alive_is_unverified(monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    state='2345 (lab) S ' + ' '.join(['0']*19)
    # field 22 is index 19 relative to after ')' (field 3). Put the known starttime in field 22.
    fields=['S']+['0']*18+['100']
    state='2345 (lab) '+ ' '.join(fields)
    with patch.object(lab_kill_process,'_trusted_allowlist',return_value={'pid':2345,'agent_id':'001','approved_action_id':'PACT-LAB-01','starttime':'100'}), patch.object(Path,'read_text',return_value=state):
        assert lab_kill_process.verify_kill_process(ACT,timeout_seconds=0) is False

def test_zombie_means_no_longer_running(monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    fields=['Z']+['0']*18+['100']
    state='2345 (lab) '+ ' '.join(fields)
    with patch.object(lab_kill_process,'_trusted_allowlist',return_value={'pid':2345,'agent_id':'001','approved_action_id':'PACT-LAB-01','starttime':'100'}), patch.object(Path,'read_text',return_value=state):
        assert lab_kill_process.verify_kill_process(ACT,timeout_seconds=0) is True

def test_receiver_does_not_report_success_unverified(monkeypatch):
    import io, sys
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    monkeypatch.setattr(sys,'stdin',io.StringIO('{}\n'))
    stdout=io.StringIO();monkeypatch.setattr(sys,'stdout',stdout)
    with patch('secure_receiver.parse_authorized_message',return_value=ACT),patch('lab_kill_process.execute_kill_process',return_value={'status':'EXECUTED_UNVERIFIED'}),patch('lab_kill_process.verify_kill_process',return_value=False):
        code=agent_receiver.main()
    assert code != 0
    assert json.loads(stdout.getvalue())['success'] is False
