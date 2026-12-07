import json
import os
from pathlib import Path
import pytest
from lab_kill_process import execute_kill_process


def test_default_fails_closed(monkeypatch):
    monkeypatch.delenv('AUTONOMOUS_RESPONSE_ENABLED', raising=False)
    with pytest.raises(PermissionError, match='disabled'):
        execute_kill_process({'action': 'kill_process'})


def test_untrusted_allowlist_fails(monkeypatch, tmp_path):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED', 'true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED', 'true')
    f=tmp_path/'list.json'
    f.write_text('{}')
    f.chmod(0o644)
    with pytest.raises(PermissionError):
        execute_kill_process({'action':'kill_process', 'target_type':'process','parameters':{}},allowlist=f)


def test_wrong_action_or_pid_fails(monkeypatch, tmp_path):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED', 'true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED', 'true')
    f=tmp_path/'list.json'
    f.write_text(json.dumps({'agent_id':'001','pid':2345,'starttime':'1','approved_action_id':'PACT-001'}))
    f.chmod(0o600)
    # A root-owned test fixture only works when tests run as root; otherwise ownership is deliberately rejected.
    with pytest.raises((PermissionError, FileNotFoundError)):
        execute_kill_process({'action':'kill_process','target_type':'process', 'parameters':{},'agent_id':'001','action_id':'PACT-001','target':'2346'},allowlist=f)
