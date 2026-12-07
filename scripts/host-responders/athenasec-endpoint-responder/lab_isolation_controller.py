"""Host-only disposable lab isolation with durable expiry and independent verification.

Not an agent handler or Cortex authorization layer. Caller must prove authorization;
this controller additionally demands an exact root-owned allowlist and safe network.
"""
from __future__ import annotations
import fcntl
import json
import os
import re
import stat
import time
from pathlib import Path

from lab_isolation_expiry import (_docker, _inspect, _secure_dir, _write_record,
                                  CONTAINER, ACTION_ID, NETWORK)

STATE_DIR = Path('/var/lib/athenasec/host-isolation')
ALLOWLIST = Path('/etc/athenasec/secrets/endpoint/lab-isolation-allowlist.json')


def _secure_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1):
        raise PermissionError('Unsafe action allowlist')


def _validate_action(action, allowlist):
    if not isinstance(action, dict) or set(action) != {'action', 'action_id', 'agent_id', 'target_type', 'target', 'parameters'}:
        raise PermissionError('Unexpected action contract')
    if (action['action'] != 'isolate_host' or action['agent_id'] != '001'
            or action['target_type'] != 'endpoint' or action['target'] != CONTAINER):
        raise PermissionError('Wrong lab target')
    aid = action['action_id']
    if not isinstance(aid, str) or not ACTION_ID.fullmatch(aid):
        raise PermissionError('Bad action ID')
    params = action['parameters']
    if not isinstance(params, dict) or set(params) != {'duration_minutes'}:
        raise PermissionError('Bad action parameters')
    minutes = params['duration_minutes']
    if type(minutes) is not int or not 1 <= minutes <= 240:
        raise PermissionError('Bad duration')
    _secure_file(allowlist)
    cfg = json.loads(allowlist.read_text())
    if (not isinstance(cfg, dict) or set(cfg) != {'action_id', 'agent_id', 'container', 'network', 'duration_minutes'}
            or cfg['action_id'] != aid or cfg['agent_id'] != '001'
            or cfg['container'] != CONTAINER or cfg['duration_minutes'] != minutes):
        raise PermissionError('Exact-action allowlist mismatch')
    network = cfg['network']
    if (not isinstance(network, str) or not NETWORK.fullmatch(network)
            or network in {'host', 'bridge', 'none'}):
        raise PermissionError('Not a dedicated lab network')
    return aid, minutes, network


def isolate(*, action, allowlist=ALLOWLIST, state_dir=STATE_DIR,
            runner=_docker, now=None, enabled=None):
    # No endpoint agent receives Docker access. This is a host-only privileged controller.
    if enabled is None:
        enabled = (os.getenv('AUTONOMOUS_RESPONSE_ENABLED') == 'true'
                   and os.getenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') == 'true'
                   and os.getenv('ATHENASEC_HOST_ISOLATION_ENABLED') == 'true')
    if not enabled:
        raise PermissionError('Host isolation kill switches disabled')
    aid, minutes, network = _validate_action(action, allowlist)
    _secure_dir(state_dir)
    lock_path = state_dir / '.expiry.lock'
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError('Unsafe lock')
        fcntl.flock(fd, fcntl.LOCK_EX)
        if list(state_dir.glob('PACT-*.json')):
            # Reject overlapping isolation, even if other records are restored;
            # operators must explicitly archive old records before new actions.
            raise PermissionError('Existing isolation state requires reconciliation')
        inspected = _inspect(runner, CONTAINER)
        host = inspected.get('HostConfig') or {}
        networks = (inspected.get('NetworkSettings') or {}).get('Networks') or {}
        identity = inspected.get('Id')
        if (inspected.get('Name') != '/' + CONTAINER or not isinstance(identity, str)
                or not re.fullmatch(r'[a-f0-9]{64}', identity)
                or host.get('Privileged') is not False
                or host.get('NetworkMode') in ('host', 'none')
                or set(networks) != {network}):
            raise PermissionError('Lab not isolated on exactly one dedicated network')
        # Ensure this is a private, non-shared network. Must not affect arbitrary peers.
        details = json.loads(runner(['network', 'inspect', network]))
        if not isinstance(details, list) or len(details) != 1:
            raise PermissionError('Invalid network inspection')
        nd = details[0]
        peers = nd.get('Containers') or {}
        if (nd.get('Name') != network or nd.get('Driver') != 'bridge'
                or nd.get('Internal') is not True or nd.get('Scope') != 'local'
                or set(peers) != {identity}):
            raise PermissionError('Network not private, internal, and exclusive')
        timestamp = int(time.time() if now is None else now)
        record = {'version': 1, 'action_id': aid, 'container': CONTAINER,
                  'container_id': identity, 'network': network,
                  'expires_at': timestamp + minutes * 60, 'state': 'PREPARED'}
        path = state_dir / (aid + '.json')
        osfd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(osfd, 'w') as output:
            json.dump(record, output, sort_keys=True)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        # Persist the directory entry BEFORE disconnect so crash recovery can reconnect.
        dirfd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        try:
            runner(['network', 'disconnect', network, CONTAINER])
            observed = _inspect(runner, CONTAINER)
            if (observed.get('Id') != identity or
                    network in ((observed.get('NetworkSettings') or {}).get('Networks') or {})):
                raise RuntimeError('Independent isolation verification failed')
            record['state'] = 'ISOLATED'
            _write_record(path, record)
            return {'action_id': aid, 'status': 'ENDPOINT_VERIFIED',
                    'expires_at': record['expires_at'], 'container_id': identity}
        except Exception:
            # Prepared record remains durable. Attempt immediate recovery.
            try:
                observed = _inspect(runner, CONTAINER)
                if observed.get('Id') == identity:
                    current = ((observed.get('NetworkSettings') or {}).get('Networks') or {})
                    if network not in current:
                        runner(['network', 'connect', network, CONTAINER])
                    observed = _inspect(runner, CONTAINER)
                    current = ((observed.get('NetworkSettings') or {}).get('Networks') or {})
                    if observed.get('Id') == identity and network in current:
                        record['state'] = 'RESTORED'
                        _write_record(path, record)
            except Exception:
                pass  # Retain PREPARED for the independent recovery watchdog.
            raise
    finally:
        os.close(fd)
