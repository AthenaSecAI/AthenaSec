"""Fail-closed LAB container network isolation HOST-side adapter.

Never run inside a Wazuh agent or give the agent Docker socket access.
The isolated agent loses network reachability; host retains Docker control.
Only an explicitly pinned, disposable container and network can be affected.
Network disconnect and reconnect require a separately authorized controller;
this module is not wired into the live Cortex dispatch path.
"""
from __future__ import annotations
import json
import os
import re
import stat
import subprocess
from pathlib import Path

CONTAINER = 'athenasec-endpoint-lab-v2'
AGENT = '001'
ACTION_ID = re.compile(r'^PACT-[A-Za-z0-9-]{1,100}$')
DEFAULT_ALLOWLIST = Path('/etc/athenasec/secrets/endpoint/lab-isolation-allowlist.json')
DEFAULT_STATE = Path('/var/lib/athenasec/host-isolation')


def _private_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) & 0o077 or info.st_nlink != 1):
        raise PermissionError('Untrusted allowlist or state file')


def _private_dir(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
        raise PermissionError('Untrusted isolation state directory')


def _execute(argv):
    return subprocess.run(argv, text=True, capture_output=True, check=True, timeout=20).stdout


def _inspect(runner, container):
    value = json.loads(runner(['/usr/bin/docker', 'inspect', container]))
    if not isinstance(value, list) or len(value) != 1:
        raise RuntimeError('Unrecognized Docker inspect response')
    return value[0]


def _validate(action, *, allowlist, state, runner):
    if (os.environ.get('AUTONOMOUS_RESPONSE_ENABLED') != 'true'
            or os.environ.get('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') != 'true'
            or os.environ.get('ATHENASEC_HOST_ISOLATION_ENABLED') != 'true'):
        raise PermissionError('Host lab isolation disabled')
    if (not isinstance(action, dict) or action.get('action') != 'isolate_host'
            or action.get('agent_id') != AGENT or action.get('target_type') != 'endpoint'
            or action.get('target') != CONTAINER):
        raise PermissionError('Untrusted container identity')
    aid = action.get('action_id')
    if not isinstance(aid, str) or not ACTION_ID.fullmatch(aid):
        raise PermissionError('Invalid action identity')
    params = action.get('parameters')
    if (not isinstance(params, dict) or set(params) != {'duration_minutes'}
            or type(params['duration_minutes']) is not int
            or not 1 <= params['duration_minutes'] <= 240):
        raise PermissionError('Invalid duration')
    _private_file(allowlist)
    config = json.loads(allowlist.read_text())
    if not isinstance(config, dict) or set(config) != {'action_id', 'agent_id', 'container', 'network', 'duration_minutes'}:
        raise PermissionError('Invalid exact-action allowlist')
    if config != {'action_id': aid, 'agent_id': AGENT, 'container': CONTAINER,
                  'network': config['network'], 'duration_minutes': params['duration_minutes']}:
        raise PermissionError('Exact action not allowlisted')
    network = config['network']
    if not isinstance(network, str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}', network):
        raise PermissionError('Invalid dedicated network name')
    if network in ('host', 'none', 'bridge'):
        raise PermissionError('Refuse default/shared network')
    _private_dir(state)
    inspected = _inspect(runner, CONTAINER)
    if inspected.get('Name') != '/' + CONTAINER:
        raise PermissionError('Container identity changed')
    host = inspected.get('HostConfig') or {}
    if host.get('Privileged') or host.get('NetworkMode') in ('host', 'none'):
        raise PermissionError('Unsafe lab network configuration')
    networks = (inspected.get('NetworkSettings') or {}).get('Networks') or {}
    if set(networks) != {network}:
        raise PermissionError('Endpoint does not have exactly one dedicated network')
    return network, state / (aid + '.json')


def stage_isolate_host(action, *, allowlist=DEFAULT_ALLOWLIST, state=DEFAULT_STATE, runner=_execute):
    """Stage an exact-action snapshot ONLY. No network is disconnected.

    A host controller must durably arrange guaranteed expiry/reconnect before
    invoking Docker network disconnect. A staged snapshot is NOT execution.
    """
    network, path = _validate(action, allowlist=allowlist, state=state, runner=runner)
    record = {'action_id': action['action_id'], 'agent_id': AGENT,
              'container': CONTAINER, 'network': network,
              'duration_minutes': action['parameters']['duration_minutes'],
              'status': 'STAGED_NOT_EXECUTED'}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as file:
        json.dump(record, file)
        file.write('\n')
        file.flush()
        os.fsync(file.fileno())
    return record


def verify_isolated(action, *, allowlist=DEFAULT_ALLOWLIST, state=DEFAULT_STATE, runner=_execute):
    """Require separately authorized identity + exactly absent dedicated network.

    A missing network alone does not prove successful Cortex execution.
    """
    network, path = _validate_preexisting(action, allowlist=allowlist, state=state)
    inspected = _inspect(runner, CONTAINER)
    if inspected.get('Name') != '/' + CONTAINER:
        return False
    networks = (inspected.get('NetworkSettings') or {}).get('Networks') or {}
    return network not in networks


def _validate_preexisting(action, *, allowlist, state):
    if (os.environ.get('AUTONOMOUS_RESPONSE_ENABLED') != 'true'
            or os.environ.get('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') != 'true'
            or os.environ.get('ATHENASEC_HOST_ISOLATION_ENABLED') != 'true'):
        raise PermissionError('Host isolation disabled')
    if not isinstance(action, dict) or action.get('action') != 'isolate_host' or action.get('agent_id') != AGENT or action.get('target') != CONTAINER:
        raise PermissionError('Invalid host action')
    aid = action.get('action_id')
    if not isinstance(aid, str) or not ACTION_ID.fullmatch(aid):
        raise PermissionError('Invalid action identity')
    _private_file(allowlist)
    _private_dir(state)
    config = json.loads(allowlist.read_text())
    if (not isinstance(config, dict) or config.get('action_id') != aid
            or config.get('agent_id') != AGENT or config.get('container') != CONTAINER
            or config.get('duration_minutes') != action.get('parameters', {}).get('duration_minutes')):
        raise PermissionError('Exact action not allowlisted')
    network = config.get('network')
    if not isinstance(network, str) or network in ('host', 'bridge', 'none') or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}', network):
        raise PermissionError('Untrusted network')
    path = state / (aid + '.json')
    _private_file(path)
    if json.loads(path.read_text()) != {
        'action_id': aid, 'agent_id': AGENT, 'container': CONTAINER,
        'network': network, 'duration_minutes': config['duration_minutes'],
        'status': 'STAGED_NOT_EXECUTED'}:
        raise PermissionError('Untrusted state')
    return network, path
