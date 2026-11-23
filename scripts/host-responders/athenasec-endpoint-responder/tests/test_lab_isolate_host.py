import json
import os
import stat
from types import SimpleNamespace
import pytest
from lab_isolate_host import stage_isolate_host, verify_isolated


def make(tmp_path, monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED', 'true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED', 'true')
    monkeypatch.setenv('ATHENASEC_HOST_ISOLATION_ENABLED', 'true')
    allow = tmp_path/'allow.json'
    directory = tmp_path/'store'
    directory.mkdir(mode=0o700)
    action = {'action': 'isolate_host', 'agent_id': '001', 'action_id': 'PACT-LAB-01',
              'target_type': 'endpoint', 'target': 'athenasec-endpoint-lab-v2',
              'parameters': {'duration_minutes': 10}}
    config = {'action_id': 'PACT-LAB-01', 'agent_id': '001',
              'container': 'athenasec-endpoint-lab-v2',
              'network': 'athenasec-test-private', 'duration_minutes': 10}
    allow.write_text(json.dumps(config)); allow.chmod(0o600)
    # ci fixture paths are owned by current test user, root in production.
    monkeypatch.setattr('lab_isolate_host._private_file', lambda p: None)
    monkeypatch.setattr('lab_isolate_host._private_dir', lambda p: None)
    def runner(argv):
        assert argv == ['/usr/bin/docker', 'inspect', 'athenasec-endpoint-lab-v2']
        return json.dumps([{'Name': '/athenasec-endpoint-lab-v2',
          'HostConfig': {'Privileged': False, 'NetworkMode': 'athenasec-test-private'},
          'NetworkSettings': {'Networks': {'athenasec-test-private': {}}}}])
    return action, allow, directory, runner


def test_stage_does_not_disconnect(tmp_path, monkeypatch):
    action, allow, state, runner = make(tmp_path, monkeypatch)
    result = stage_isolate_host(action, allowlist=allow, state=state, runner=runner)
    assert result['status'] == 'STAGED_NOT_EXECUTED'
    assert (state/'PACT-LAB-01.json').exists()


def test_stage_replay_denied(tmp_path, monkeypatch):
    action, allow, state, runner = make(tmp_path, monkeypatch)
    stage_isolate_host(action, allowlist=allow, state=state, runner=runner)
    with pytest.raises(FileExistsError):
        stage_isolate_host(action, allowlist=allow, state=state, runner=runner)

@pytest.mark.parametrize('change', [
    {'target':'prod-host'}, {'agent_id':'000'},
    {'parameters':{'duration_minutes':241}},
    {'parameters':{'duration_minutes':True}},
    {'action_id':'BAD'},
])
def test_invalid_action_rejected(tmp_path, monkeypatch, change):
    action, allow, state, runner = make(tmp_path, monkeypatch)
    action.update(change)
    with pytest.raises(PermissionError):
        stage_isolate_host(action, allowlist=allow, state=state, runner=runner)


def test_disabled_rejected(tmp_path, monkeypatch):
    action, allow, state, runner = make(tmp_path, monkeypatch)
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED', 'false')
    with pytest.raises(PermissionError):
        stage_isolate_host(action, allowlist=allow, state=state, runner=runner)


def test_shared_network_denied(tmp_path, monkeypatch):
    action, allow, state, runner = make(tmp_path, monkeypatch)
    data = json.loads(allow.read_text()); data['network']='bridge'
    allow.write_text(json.dumps(data))
    with pytest.raises(PermissionError):
        stage_isolate_host(action, allowlist=allow, state=state, runner=runner)


def test_isolation_verification_uses_network_state(tmp_path, monkeypatch):
    action, allow, state, runner = make(tmp_path, monkeypatch)
    stage_isolate_host(action, allowlist=allow, state=state, runner=runner)
    assert not verify_isolated(action, allowlist=allow, state=state, runner=runner)
    def disconnected(argv):
        return json.dumps([{'Name':'/athenasec-endpoint-lab-v2', 'NetworkSettings':{'Networks':{}}}])
    assert verify_isolated(action, allowlist=allow, state=state, runner=disconnected)
