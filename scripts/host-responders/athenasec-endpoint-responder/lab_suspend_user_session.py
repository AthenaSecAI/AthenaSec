"""Lab-only reversible process suspension for disposable user sessions.

Not a replacement for logind session management. Freezes existing account processes
only; explicitly fail-closed if the required process evidence cannot be obtained.
"""
from __future__ import annotations

import fcntl
import json
import os
import pwd
import re
import signal
import stat
import time
from pathlib import Path

ALLOWLIST = Path('/etc/athenasec/secrets/endpoint/lab-session-allowlist.json')
STORE = Path('/var/lib/athenasec/endpoint/lab-sessions')
USER_RE = re.compile(r'^athenasec-lab-[a-z0-9_-]{1,40}$')
ACTION_RE = re.compile(r'^PACT-[A-Za-z0-9-]{1,100}$')
AGENT_RE = re.compile(r'^[0-9]{3,8}$')


def _secure_regular(path: Path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1):
        raise PermissionError('Untrusted lab session file')
    return info


def _config(action, *, allowlist=ALLOWLIST, store=STORE, user_lookup=pwd.getpwnam):
    if (os.getenv('AUTONOMOUS_RESPONSE_ENABLED') != 'true'
            or os.getenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') != 'true'):
        raise PermissionError('Endpoint execution disabled')
    if (action.get('action') != 'suspend_user_session'
            or action.get('target_type') != 'account'):
        raise PermissionError('Unsupported operation')
    name, action_id, agent_id = (action.get(x) for x in ('target', 'action_id', 'agent_id'))
    if not isinstance(name, str) or not USER_RE.fullmatch(name):
        raise PermissionError('Only disposable lab account allowed')
    if not isinstance(action_id, str) or not ACTION_RE.fullmatch(action_id):
        raise PermissionError('Invalid action ID')
    if not isinstance(agent_id, str) or not AGENT_RE.fullmatch(agent_id) or agent_id == '000':
        raise PermissionError('Invalid agent ID')
    params = action.get('parameters')
    if (not isinstance(params, dict) or set(params) != {'duration_minutes'}
            or type(params['duration_minutes']) is not int
            or not 1 <= params['duration_minutes'] <= 60):
        raise PermissionError('Invalid containment duration')
    _secure_regular(allowlist)
    allowed = json.loads(allowlist.read_text())
    if allowed != {'action_id': action_id, 'agent_id': agent_id,
                   'account': name, 'duration_minutes': params['duration_minutes']}:
        raise PermissionError('Exact-action account allowlist does not match')
    info = user_lookup(name)
    if info.pw_uid < 1000 or info.pw_uid in (os.getuid(), os.geteuid()):
        raise PermissionError('Protected account')
    metadata = store.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0
            or stat.S_IMODE(metadata.st_mode) & 0o077):
        raise PermissionError('Untrusted state directory')
    return info.pw_uid, store / (action_id + '.json'), store / (name + '.lock')


def _proc_info(pid, *, proc=Path('/proc')):
    """Read UID, process state and process start ticks; reject unreadable entries."""
    process = proc / str(pid)
    stat_text = (process / 'stat').read_text()
    tail = stat_text.rsplit(') ', 1)[1].split()
    state = tail[0]
    start_ticks = int(tail[19])  # field 22 (after comm and state)
    for line in (process / 'status').read_text().splitlines():
        if line.startswith('Uid:'):
            return (int(line.split()[1]), start_ticks, state)
    raise RuntimeError('Missing process owner')


def _list_account_processes(uid, *, proc=Path('/proc'), exclude=None):
    exclude = set(exclude or ())
    found = []
    for path in proc.iterdir():
        if not path.name.isdecimal():
            continue
        pid = int(path.name)
        if pid <= 1 or pid in exclude:
            continue
        try:
            owner, start, state = _proc_info(pid, proc=proc)
        except (OSError, ValueError, IndexError):
            continue  # process may have exited concurrently
        if owner == uid:
            found.append({'pid': pid, 'start': start, 'state': state})
    return sorted(found, key=lambda x: x['pid'])


def _open_lock(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
        os.close(fd)
        raise PermissionError('Untrusted session lock')
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _write_state(path, record):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(record, f)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())


def _read_state(path):
    _secure_regular(path)
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or set(data) != {'uid', 'action_id', 'processes'}:
        raise PermissionError('Invalid session state')
    if (not isinstance(data['processes'], list) or len(data['processes']) > 16
            or not data['processes']):
        raise PermissionError('Invalid recorded processes')
    if any(set(item) != {'pid', 'start'} or type(item['pid']) is not int
           or type(item['start']) is not int for item in data['processes']):
        raise PermissionError('Invalid process identity')
    return data


def _signal_exact(item, uid, sig, *, proc, kill):
    def check():
        observed = _proc_info(item['pid'], proc=proc)
        if (observed[0], observed[1]) != (uid, item['start']):
            raise PermissionError('PID identity changed before signaling')

    if kill is not None:
        check()
        kill(item['pid'], sig)
        return
    if proc != Path('/proc') or not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
        raise PermissionError('Native pidfd support is required for session signaling')
    fd = os.pidfd_open(item['pid'])
    try:
        check()
        signal.pidfd_send_signal(fd, sig)
    finally:
        os.close(fd)


def _wait_for_observation(check):
    deadline = time.monotonic() + 1
    while True:
        if check():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


def execute_suspend_user_session(action, *, allowlist=ALLOWLIST, store=STORE,
                                 user_lookup=pwd.getpwnam, proc=Path('/proc'), kill=None):
    uid, state, lock = _config(action, allowlist=allowlist, store=store, user_lookup=user_lookup)
    lock_fd = _open_lock(lock)
    try:
        if state.exists() or state.is_symlink():
            raise PermissionError('Session already suspended or unreconciled')
        processes = _list_account_processes(uid, proc=proc, exclude={os.getpid(), os.getppid()})
        if not 1 <= len(processes) <= 16 or any(item['state'] in ('Z', 'X', 'x') for item in processes):
            raise RuntimeError('No eligible stable disposable session')
        for item in processes:
            if item['state'] in ('T', 't'):
                raise PermissionError('Already stopped session process')
        saved = [{'pid': p['pid'], 'start': p['start']} for p in processes]
        _write_state(state, {'uid': uid, 'action_id': action['action_id'], 'processes': saved})
        stopped = []
        try:
            for item in saved:
                _signal_exact(item, uid, signal.SIGSTOP, proc=proc, kill=kill)
                stopped.append(item)
            if not _wait_for_observation(lambda: verify_suspend_user_session(
                    action, allowlist=allowlist, store=store, user_lookup=user_lookup, proc=proc)):
                raise RuntimeError('Session suspension not verified')
        except Exception:
            # Roll back only processes still matching exact recorded PID/start ticks.
            for item in stopped:
                try:
                    _signal_exact(item, uid, signal.SIGCONT, proc=proc, kill=kill)
                except (OSError, ValueError, IndexError):
                    pass
            raise  # preserve reservation evidence for manual reconciliation
        return {'action_id': action['action_id'], 'agent_id': action['agent_id'],
                'operation': 'suspend_user_session', 'status': 'EXECUTED_UNVERIFIED',
                'process_count': len(saved)}
    finally:
        os.close(lock_fd)


def verify_suspend_user_session(action, *, allowlist=ALLOWLIST, store=STORE,
                                user_lookup=pwd.getpwnam, proc=Path('/proc')):
    uid, state, _ = _config(action, allowlist=allowlist, store=store, user_lookup=user_lookup)
    record = _read_state(state)
    if record['uid'] != uid or record['action_id'] != action['action_id']:
        raise PermissionError('Session state mismatch')
    for item in record['processes']:
        owner, start, process_state = _proc_info(item['pid'], proc=proc)
        if (owner, start) != (uid, item['start']) or process_state not in ('T', 't'):
            return False
    # Reject new processes by account while containment is claimed.
    current = _list_account_processes(uid, proc=proc, exclude={os.getpid(), os.getppid()})
    return {p['pid'] for p in current} == {p['pid'] for p in record['processes']}


def rollback_suspend_user_session(action, *, allowlist=ALLOWLIST, store=STORE,
                                  user_lookup=pwd.getpwnam, proc=Path('/proc'), kill=None):
    uid, state, lock = _config(action, allowlist=allowlist, store=store, user_lookup=user_lookup)
    lock_fd = _open_lock(lock)
    try:
        record = _read_state(state)
        if record['uid'] != uid or record['action_id'] != action['action_id']:
            raise PermissionError('Session state mismatch')
        for item in record['processes']:
            owner, start, process_state = _proc_info(item['pid'], proc=proc)
            if (owner, start) != (uid, item['start']):
                raise PermissionError('PID identity mismatch; refuse rollback')
            if process_state in ('T', 't'):
                _signal_exact(item, uid, signal.SIGCONT, proc=proc, kill=kill)

        def resumed():
            for item in record['processes']:
                owner, start, process_state = _proc_info(item['pid'], proc=proc)
                if (owner, start) != (uid, item['start']):
                    raise RuntimeError('Session identity changed during resumption')
                if process_state in ('T', 't'):
                    return False
            return True

        if not _wait_for_observation(resumed):
            raise RuntimeError('Session resumption not verified')
        return {'action_id': action['action_id'], 'operation': 'suspend_user_session',
                'status': 'ROLLBACK_VERIFIED'}
    finally:
        os.close(lock_fd)
