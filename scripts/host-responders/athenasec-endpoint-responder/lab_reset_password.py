"""Opt-in disposable lab account password rotation, with verified shadow update.

Requires a signed receiver action and a root-controlled, exact-action allowlist.
Never returns the newly generated password or a shadow hash in the receipt.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import secrets
import stat
import subprocess
from pathlib import Path

ALLOWLIST = Path('/etc/athenasec/secrets/endpoint/lab-password-allowlist.json')
STORE = Path('/var/lib/athenasec/endpoint/lab-password-rotation')
ACCOUNT = re.compile(r'^athenasec-lab-[a-z0-9_-]{1,40}$')
ACTION = re.compile(r'^PACT-[A-Za-z0-9-]{1,100}$')
AGENT = re.compile(r'^[0-9]{3,8}$')


def _config(action, *, allowlist: Path, store: Path, get_user=pwd.getpwnam, operation="reset_password"):
    if os.environ.get('AUTONOMOUS_RESPONSE_ENABLED') != 'true' or os.environ.get('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') != 'true':
        raise PermissionError('Lab endpoint execution disabled')
    if action.get('action') != operation or action.get('target_type') != 'account' or action.get('parameters') != {}:
        raise PermissionError('Unsupported lab account operation')
    name, action_id, agent_id = action.get('target'), action.get('action_id'), action.get('agent_id')
    if not isinstance(name, str) or not ACCOUNT.fullmatch(name):
        raise PermissionError('Only dedicated disposable lab accounts are eligible')
    if not isinstance(action_id, str) or not ACTION.fullmatch(action_id):
        raise PermissionError('Invalid action identity')
    if not isinstance(agent_id, str) or not AGENT.fullmatch(agent_id) or agent_id == '000':
        raise PermissionError('Invalid agent identity')
    info = allowlist.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1:
        raise PermissionError('Untrusted account allowlist')
    record = json.loads(allowlist.read_text())
    if not isinstance(record, dict) or set(record) != {'action_id', 'agent_id', 'account'}:
        raise PermissionError('Untrusted account allowlist schema')
    if record != {'action_id': action_id, 'agent_id': agent_id, 'account': name}:
        raise PermissionError('Account not explicitly allowlisted')
    account = get_user(name)
    if account.pw_uid < 1000 or account.pw_uid == os.getuid() or account.pw_uid == os.geteuid():
        raise PermissionError('Protected account')
    directory = store.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o077:
        raise PermissionError('Untrusted password state directory')
    return name, action_id, store / f'{action_id}.json', store / f'{action_id}.credential'


def _shadow_hash(name, *, run=subprocess.run):
    result = run(['/usr/bin/getent', 'shadow', name], capture_output=True, text=True, timeout=5, check=True)
    entries = result.stdout.rstrip('\n').split(':')
    if len(entries) < 2 or entries[0] != name or not entries[1]:
        raise RuntimeError('Invalid current shadow entry')
    return entries[1]


def _set_hash(name, hashed, *, run=subprocess.run):
    if not hashed or any(char in hashed for char in ':\n\r\0'):
        raise ValueError('Invalid password hash')
    run(['/usr/sbin/chpasswd', '-e'], input=f'{name}:{hashed}\n', text=True,
        capture_output=True, timeout=10, check=True)


def execute_reset_password(action, *, allowlist=ALLOWLIST, store=STORE,
                           get_user=pwd.getpwnam, run=subprocess.run):
    name, action_id, state, credential = _config(action, allowlist=allowlist, store=store, get_user=get_user)
    if state.exists() or state.is_symlink() or credential.exists() or credential.is_symlink():
        raise PermissionError('Already rotated or unreconciled account')
    previous_hash = _shadow_hash(name, run=run)
    if previous_hash in ('!', '*', '!!'):
        raise PermissionError('Locked or unset account excluded')
    password = secrets.token_urlsafe(36)
    hash_result = run(['/usr/bin/openssl', 'passwd', '-6', '-stdin'], input=password + '\n',
                      text=True, capture_output=True, timeout=10, check=True)
    new_hash = hash_result.stdout.strip()
    if not new_hash.startswith('$6$') or any(x in new_hash for x in ('\n', ':')):
        raise RuntimeError('Invalid generated password hash')
    # Reserve both immutable credential and rollback state before changing the account.
    reserved = []
    try:
        for path, content in (
            (state, json.dumps({'account': name, 'action_id': action_id, 'old_hash': previous_hash, 'new_hash': new_hash}) + '\n'),
            (credential, password + '\n'),
        ):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            reserved.append(path)
            with os.fdopen(fd, 'w') as file:
                file.write(content)
                file.flush()
                os.fsync(file.fileno())
        _set_hash(name, new_hash, run=run)
        if _shadow_hash(name, run=run) != new_hash:
            raise RuntimeError('New password hash not independently verified')
    except Exception:
        # Never remove rollback evidence after a failed account mutation.
        try:
            if _shadow_hash(name, run=run) == new_hash:
                _set_hash(name, previous_hash, run=run)
        except Exception:
            pass
        # A persistent reservation deliberately prevents accidental replay.
        raise
    return {'action_id': action_id, 'agent_id': action['agent_id'],
            'operation': 'reset_password', 'status': 'EXECUTED_UNVERIFIED'}


def verify_reset_password(action, *, allowlist=ALLOWLIST, store=STORE,
                          get_user=pwd.getpwnam, run=subprocess.run):
    name, action_id, state, credential = _config(action, allowlist=allowlist, store=store, get_user=get_user)
    for path in (state, credential):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1:
            raise PermissionError('Untrusted password rotation evidence')
    doc = json.loads(state.read_text())
    if set(doc) != {'account', 'action_id', 'old_hash', 'new_hash'} or doc['account'] != name or doc['action_id'] != action_id:
        raise PermissionError('Password state identity mismatch')
    return _shadow_hash(name, run=run) == doc['new_hash']


def rollback_reset_password(action, *, allowlist=ALLOWLIST, store=STORE,
                            get_user=pwd.getpwnam, run=subprocess.run):
    """Restore the pre-rotation hash only while the current hash matches ours."""
    name, action_id, state, credential = _config(action, allowlist=allowlist, store=store, get_user=get_user)
    info = state.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_nlink != 1:
        raise PermissionError('Untrusted rollback state')
    doc = json.loads(state.read_text())
    if (not isinstance(doc, dict) or set(doc) != {'account', 'action_id', 'old_hash', 'new_hash'}
            or doc['account'] != name or doc['action_id'] != action_id):
        raise PermissionError('Rollback identity mismatch')
    if _shadow_hash(name, run=run) != doc['new_hash']:
        raise PermissionError('Account credentials changed; rollback prohibited')
    _set_hash(name, doc['old_hash'], run=run)
    if _shadow_hash(name, run=run) != doc['old_hash']:
        raise RuntimeError('Rollback verification failed')
    # Keep evidence and credential in place to prevent replay or unauthorized reuse.
    return {'action_id': action_id, 'operation': 'reset_password', 'status': 'ROLLBACK_VERIFIED'}
