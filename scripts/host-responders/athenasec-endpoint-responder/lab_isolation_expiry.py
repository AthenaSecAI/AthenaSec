"""Durable, fail-closed host-side expiry rollback for disposable AthenaSec lab containers.

Does NOT isolate a container. Never manipulates the Docker host's firewall.
Does not depend on global execution switch: restoring connectivity must always work.
"""
from __future__ import annotations
import fcntl
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path

STATE_DIR = Path('/var/lib/athenasec/host-isolation')
CONTAINER = 'athenasec-endpoint-lab-v2'
ACTION_ID = re.compile(r'^PACT-[A-Za-z0-9-]{1,100}$')
NETWORK = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$')


def _docker(args):
    return subprocess.run(['/usr/bin/docker', *args], check=True,
                          capture_output=True, text=True, timeout=30).stdout


def _secure_dir(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
        raise PermissionError('Unsafe root-owned isolation state directory')


def _secure_record(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1:
        raise PermissionError('Unsafe isolation record')


def _inspect(runner, container):
    raw = json.loads(runner(['inspect', container]))
    if not isinstance(raw, list) or len(raw) != 1 or not isinstance(raw[0], dict):
        raise ValueError('Invalid Docker response')
    return raw[0]


def _read_record(path):
    _secure_record(path)
    value = json.loads(path.read_text())
    required = {'version', 'action_id', 'container', 'container_id', 'network',
                'expires_at', 'state'}
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError('Unrecognized isolation record')
    if (value['version'] != 1 or value['container'] != CONTAINER
            or not isinstance(value['action_id'], str) or not ACTION_ID.fullmatch(value['action_id'])
            or not isinstance(value['container_id'], str) or not re.fullmatch('[a-f0-9]{64}', value['container_id'])
            or not isinstance(value['network'], str) or not NETWORK.fullmatch(value['network'])
            or value['network'] in ('bridge', 'host', 'none')
            or type(value['expires_at']) is not int
            or value['state'] not in ('PREPARED', 'ISOLATED', 'RESTORED')):
        raise ValueError('Unsafe isolation record content')
    return value


def _write_record(path, record):
    """Atomically update only an already-protected, root-owned state record."""
    _secure_record(path)
    temporary = path.with_name('.' + path.name + '.tmp-' + str(os.getpid()))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(record, f, sort_keys=True)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
        dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if temporary.exists():
            temporary.unlink()


def reconcile_expired(*, state_dir=STATE_DIR, runner=_docker, now=None):
    """Reconnect only the original pinned container to its dedicated network.

    PREPARED is reconciled too: if process crashed after disconnect but before
    marking ISOLATED, expiry still restores connectivity. Lock prevents races.
    """
    _secure_dir(state_dir)
    current = int(time.time() if now is None else now)
    results = []
    lock = state_dir / '.expiry.lock'
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError('Unsafe expiry lock')
        fcntl.flock(fd, fcntl.LOCK_EX)
        for path in sorted(state_dir.glob('PACT-*.json')):
            record = _read_record(path)
            if record['state'] == 'RESTORED' or record['expires_at'] > current:
                continue
            inspected = _inspect(runner, CONTAINER)
            if (inspected.get('Id') != record['container_id']
                    or inspected.get('Name') != '/' + CONTAINER):
                raise RuntimeError('Container identity changed; refusing unsafe reattachment')
            networks = (inspected.get('NetworkSettings') or {}).get('Networks') or {}
            if record['network'] not in networks:
                # Rejoin exactly the recorded private network. Never select a new network.
                runner(['network', 'connect', record['network'], CONTAINER])
                checked = _inspect(runner, CONTAINER)
                found = (checked.get('NetworkSettings') or {}).get('Networks') or {}
                if checked.get('Id') != record['container_id'] or record['network'] not in found:
                    raise RuntimeError('Network reconnection was not independently verified')
            record['state'] = 'RESTORED'
            _write_record(path, record)
            results.append(record['action_id'])
    finally:
        os.close(fd)
    return results


if __name__ == '__main__':
    print(json.dumps({'restored_action_ids': reconcile_expired()}))
