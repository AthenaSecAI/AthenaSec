"""Opt-in, lab-only endpoint operation; never enabled implicitly.

This deliberately supports only a process pre-registered in a root-owned
allowlist, for demonstration of an observable endpoint side effect.
"""
from __future__ import annotations

import json
import os
import signal
import stat
import time
from pathlib import Path

ALLOWLIST = Path('/etc/athenasec/secrets/endpoint/lab-process-allowlist.json')


def _trusted_allowlist(path: Path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise PermissionError('Lab process allowlist must be root-owned and private')
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or set(data) != {'agent_id', 'pid', 'starttime', 'approved_action_id'}:
        raise PermissionError('Invalid lab allowlist')
    if type(data['pid']) is not int or data['pid'] <= 1:
        raise PermissionError('Invalid lab PID')
    return data


def process_starttime(pid: int) -> str:
    # /proc/<pid>/stat comm is enclosed in parentheses and may contain spaces.
    raw = Path(f'/proc/{pid}/stat').read_text()
    right = raw.rfind(')')
    if right == -1:
        raise RuntimeError('Invalid procfs record')
    fields = raw[right + 2:].split()
    return fields[19]  # field 22 (1-based), relative to field 3.


def verify_kill_process(action: dict, *, allowlist: Path = ALLOWLIST,
                        timeout_seconds: float = 3.0, sleep=time.sleep):
    """Confirm the exact PID/starttime no longer represents a running process.

    A SIGTERM receipt alone does not establish termination. Never send SIGKILL.
    """
    if os.getenv('AUTONOMOUS_RESPONSE_ENABLED') != 'true' or os.getenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') != 'true':
        raise PermissionError('Lab endpoint execution disabled')
    if action.get('action') != 'kill_process' or action.get('target_type') != 'process' or action.get('parameters') != {}:
        raise PermissionError('Unsupported verification action')
    record = _trusted_allowlist(allowlist)
    pid = record['pid']
    if (action.get('agent_id') != record['agent_id'] or
            action.get('action_id') != record['approved_action_id'] or
            action.get('target') != str(pid)):
        raise PermissionError('Verification action identity mismatch')
    if timeout_seconds < 0 or timeout_seconds > 10:
        raise ValueError('Invalid verification duration')
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            raw = Path(f'/proc/{pid}/stat').read_text()
        except FileNotFoundError:
            return True
        right = raw.rfind(')')
        if right < 0:
            raise RuntimeError('Malformed process identity')
        fields = raw[right + 2:].split()
        if len(fields) < 20:
            raise RuntimeError('Incomplete process identity')
        if fields[19] != str(record['starttime']):
            # Original process exited; this PID is now reused.
            return True
        if fields[0] in ('Z', 'X', 'x'):
            return True
        if time.monotonic() >= deadline:
            return False
        sleep(min(0.1, max(0, deadline - time.monotonic())))


def execute_kill_process(action: dict, *, allowlist: Path = ALLOWLIST, kill=None):
    if os.getenv('AUTONOMOUS_RESPONSE_ENABLED') != 'true' or os.getenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') != 'true':
        raise PermissionError('Lab endpoint execution disabled')
    if action.get('action') != 'kill_process' or action.get('target_type') != 'process' or action.get('parameters') != {}:
        raise PermissionError('Unsupported or invalid lab endpoint operation')
    record = _trusted_allowlist(allowlist)
    pid = record['pid']
    if (str(pid) != action.get('target') or record['agent_id'] != action.get('agent_id') or
            record['approved_action_id'] != action.get('action_id')):
        raise PermissionError('Endpoint action not explicitly allowlisted')
    if pid in (1, os.getpid(), os.getppid()):
        raise PermissionError('Protected process')

    def check_identity():
        if process_starttime(pid) != str(record['starttime']):
            raise PermissionError('Process identity changed')

    if kill is None:
        if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
            raise RuntimeError('PID file descriptor support is required for lab termination')
        fd = os.pidfd_open(pid)
        try:
            check_identity()
            signal.pidfd_send_signal(fd, signal.SIGTERM)
        finally:
            os.close(fd)
    else:
        check_identity()
        kill(pid, signal.SIGTERM)
    return {'action_id': action['action_id'], 'agent_id': action['agent_id'],
            'status': 'EXECUTED_UNVERIFIED', 'operation': 'kill_process', 'pid': pid}
