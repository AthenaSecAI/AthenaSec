import json
import os
import signal
from pathlib import Path
from types import SimpleNamespace

import pytest
import lab_suspend_user_session as module


def setup_lab(tmp_path, monkeypatch):
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED', 'true')
    monkeypatch.setenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED', 'true')
    allow = tmp_path/'allow.json'
    store = tmp_path/'store'
    store.mkdir()
    action = {'action':'suspend_user_session','target_type':'account',
              'target':'athenasec-lab-tester','action_id':'PACT-LAB-SUSPEND-1',
              'agent_id':'001','parameters':{'duration_minutes':1}}
    allow.write_text(json.dumps({'account':action['target'],
        'action_id':action['action_id'],'agent_id':'001','duration_minutes':1}))
    real_lstat = Path.lstat
    def fake_lstat(path):
        result = real_lstat(path)
        if path in (allow, store):
            return SimpleNamespace(st_mode=result.st_mode & ~0o077,
                st_uid=0, st_nlink=result.st_nlink)
        return result
    monkeypatch.setattr(Path,'lstat',fake_lstat)
    return allow,store,action


def test_default_kill_switch_off(tmp_path,monkeypatch):
    allow,store,action=setup_lab(tmp_path,monkeypatch)
    monkeypatch.setenv('AUTONOMOUS_RESPONSE_ENABLED','false')
    with pytest.raises(PermissionError,match='disabled'):
        module._config(action,allowlist=allow,store=store,
           user_lookup=lambda _:SimpleNamespace(pw_uid=2001))


def test_reject_system_account(tmp_path,monkeypatch):
    allow,store,action=setup_lab(tmp_path,monkeypatch)
    with pytest.raises(PermissionError,match='Protected'):
        module._config(action,allowlist=allow,store=store,
           user_lookup=lambda _:SimpleNamespace(pw_uid=0))


def test_exact_allowlist_rejects_different_duration(tmp_path,monkeypatch):
    allow,store,action=setup_lab(tmp_path,monkeypatch)
    action['parameters']['duration_minutes']=2
    with pytest.raises(PermissionError,match='allowlist'):
        module._config(action,allowlist=allow,store=store,
           user_lookup=lambda _:SimpleNamespace(pw_uid=2001))


def test_reject_non_disposable_target(tmp_path,monkeypatch):
    allow,store,action=setup_lab(tmp_path,monkeypatch)
    action['target']='root'
    with pytest.raises(PermissionError,match='disposable'):
        module._config(action,allowlist=allow,store=store,
           user_lookup=lambda _:SimpleNamespace(pw_uid=2001))


def test_parse_proc_start_and_uid(tmp_path):
    proc=tmp_path/'proc'
    pid=proc/'123'
    pid.mkdir(parents=True)
    # stat fields after comm: state plus enough fields to reach starttime index19
    rest=['S']+['0']*18+['876543']+['0']*5
    (pid/'stat').write_text('123 (task with spaces) '+' '.join(rest))
    (pid/'status').write_text('Name:\ttest\nUid:\t2001\t2001\t2001\t2001\n')
    assert module._proc_info(123,proc=proc)==(2001,876543,'S')


def test_no_session_processes_fails_closed(tmp_path,monkeypatch):
    allow,store,action=setup_lab(tmp_path,monkeypatch)
    monkeypatch.setattr(module,'_list_account_processes',lambda *args,**kwargs: [])
    monkeypatch.setattr(module,'_open_lock',lambda *_:os.open(os.devnull,os.O_RDONLY))
    with pytest.raises(RuntimeError,match='No eligible'):
        module.execute_suspend_user_session(action,allowlist=allow,store=store,
            user_lookup=lambda _:SimpleNamespace(pw_uid=2001))


def test_fail_closed_without_allowlist(tmp_path,monkeypatch):
    allow,store,action=setup_lab(tmp_path,monkeypatch)
    allow.unlink()
    with pytest.raises(FileNotFoundError):
        module._config(action,allowlist=allow,store=store,
            user_lookup=lambda _:SimpleNamespace(pw_uid=2001))
