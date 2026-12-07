import json
import os
from pathlib import Path
import pytest
import lab_isolation_expiry as m


def setup(tmp_path, monkeypatch, state='ISOLATED', expiry=10):
    monkeypatch.setattr(m, '_secure_dir', lambda _: None)
    monkeypatch.setattr(m, '_secure_record', lambda _: None)
    monkeypatch.setattr(m.os, 'replace', os.replace)
    record = {'version': 1, 'action_id': 'PACT-TEST-01', 'container': m.CONTAINER,
              'container_id': 'a'*64, 'network': 'private-isolation-lab',
              'expires_at': expiry, 'state': state}
    target = tmp_path/'PACT-TEST-01.json'
    target.write_text(json.dumps(record))
    return target


def test_expired_reconnects_and_records_verified(tmp_path, monkeypatch):
    path = setup(tmp_path, monkeypatch)
    connected = False
    def runner(args):
        nonlocal connected
        if args == ['inspect', m.CONTAINER]:
            return json.dumps([{'Id': 'a'*64, 'Name': '/'+m.CONTAINER,
                                'NetworkSettings': {'Networks': {'private-isolation-lab': {}} if connected else {}}}])
        assert args == ['network', 'connect', 'private-isolation-lab', m.CONTAINER]
        connected = True
        return ''
    assert m.reconcile_expired(state_dir=tmp_path, runner=runner, now=11) == ['PACT-TEST-01']
    assert json.loads(path.read_text())['state'] == 'RESTORED'
    assert m.reconcile_expired(state_dir=tmp_path, runner=runner, now=12) == []


def test_prepared_crash_state_still_reconnects(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch, state='PREPARED')
    calls = []
    def runner(args):
        calls.append(args)
        return json.dumps([{'Id': 'a'*64, 'Name': '/'+m.CONTAINER, 'NetworkSettings': {'Networks': {'private-isolation-lab': {}}}}])
    assert m.reconcile_expired(state_dir=tmp_path, runner=runner, now=11) == ['PACT-TEST-01']
    assert not any(x[0] == 'network' for x in calls)


def test_not_expired_never_runs_docker(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch, expiry=999)
    assert m.reconcile_expired(state_dir=tmp_path, runner=lambda x: pytest.fail('No Docker access'), now=11) == []


def test_container_identity_mismatch_blocks_reconnect(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    with pytest.raises(RuntimeError, match='identity'):
        m.reconcile_expired(state_dir=tmp_path, now=11, runner=lambda _: json.dumps([{'Id': 'b'*64, 'Name': '/'+m.CONTAINER}]))


def test_invalid_record_fails_closed(tmp_path, monkeypatch):
    target = setup(tmp_path, monkeypatch)
    data = json.loads(target.read_text()); data['network'] = 'bridge'
    target.write_text(json.dumps(data))
    with pytest.raises(ValueError, match='Unsafe'):
        m.reconcile_expired(state_dir=tmp_path, now=11)


def test_verification_failure_does_not_mark_restored(tmp_path, monkeypatch):
    target = setup(tmp_path, monkeypatch)
    def runner(args):
        if args[0] == 'inspect':
            return json.dumps([{'Id': 'a'*64, 'Name': '/'+m.CONTAINER, 'NetworkSettings': {'Networks': {}}}])
        return ''
    with pytest.raises(RuntimeError, match='not independently verified'):
        m.reconcile_expired(state_dir=tmp_path, runner=runner, now=11)
    assert json.loads(target.read_text())['state'] == 'ISOLATED'
