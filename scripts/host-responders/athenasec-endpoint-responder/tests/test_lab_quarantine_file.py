import hashlib
import json
from pathlib import Path
import os
import pytest
from lab_quarantine_file import execute_quarantine_file, verify_quarantine_file, rollback_quarantine_file

@pytest.fixture
def lab(tmp_path, monkeypatch):
    base, vault = tmp_path/'files', tmp_path/'vault'
    base.mkdir(); vault.mkdir()
    source = base/'lab-sample.bin'; source.write_bytes(b'athenasec lab harmless sample')
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    action = {'action': 'quarantine_file','action_id':'PACT-LAB-001', 'agent_id':'001', 'target_type':'file', 'target':digest, 'parameters':{}}
    allowlist = tmp_path/'allow.json'
    allowlist.write_text(json.dumps({'agent_id':'001','action_id':'PACT-LAB-001','relative_name':'lab-sample.bin','sha256':digest}))
    allowlist.chmod(0o600)
    return base,vault,source,allowlist,action

def call(func, lab, action=None):
    base,vault,source,allowlist,original = lab
    return func(original if action is None else action, base=base,vault=vault,allowlist=allowlist)

def test_disabled_by_default(lab,monkeypatch):
    monkeypatch.delenv('AUTONOMOUS_RESPONSE_ENABLED',raising=False)
    monkeypatch.delenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED',raising=False)
    with pytest.raises(PermissionError,match='disabled'): call(execute_quarantine_file,lab)

def test_valid_quarantine_and_rollback(lab,monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    base,vault,source,allowlist,action=lab
    result=call(execute_quarantine_file,lab)
    assert result['status']=='EXECUTED_UNVERIFIED'
    assert not source.exists()
    assert call(verify_quarantine_file,lab)
    with pytest.raises((PermissionError, FileNotFoundError)): call(execute_quarantine_file,lab)
    assert call(rollback_quarantine_file,lab)['status']=='ROLLBACK_VERIFIED'
    assert source.exists()
    assert not (vault / (action["action_id"] + ".quarantine")).exists()

def test_wrong_identity_denied(lab,monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    modified=dict(lab[-1],agent_id='002')
    with pytest.raises(PermissionError): call(execute_quarantine_file,lab,modified)

def test_changed_content_denied(lab,monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED','true')
    lab[2].write_text('changed')
    with pytest.raises(PermissionError): call(execute_quarantine_file,lab)
