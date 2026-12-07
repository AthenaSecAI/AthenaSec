"""Lab-only, signed-action-gated SHA256 quarantine with state verification and rollback.

Called only after secure_receiver.parse_authorized_message. Never expose directly to an HTTP API.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
import stat
from pathlib import Path

BASE = Path('/var/lib/athenasec/endpoint/lab-files')
VAULT = Path('/var/lib/athenasec/endpoint/lab-quarantine')
ALLOWLIST = Path('/etc/athenasec/secrets/endpoint/lab-file-allowlist.json')
ACTION_RE = re.compile(r'^PACT-[A-Za-z0-9-]{1,100}$')
SHA_RE = re.compile(r'^[0-9a-f]{64}$')


def _trusted_dir(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError('Unsafe lab directory')


def _trusted_file(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
        raise PermissionError('Untrusted lab file')


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(65536), b''):
            h.update(block)
    return h.hexdigest()


def _load_allowlist(path: Path) -> dict:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise PermissionError('Untrusted lab allowlist')
    record = json.loads(path.read_text())
    if not isinstance(record, dict) or set(record) != {'action_id', 'agent_id', 'relative_name', 'sha256'}:
        raise PermissionError('Invalid lab allowlist')
    return record


def _state(action: dict, *, base: Path, vault: Path, allowlist: Path):
    if (os.getenv('AUTONOMOUS_RESPONSE_ENABLED') != 'true'
            or os.getenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') != 'true'):
        raise PermissionError('Endpoint lab execution disabled')
    if action.get('action') != 'quarantine_file' or action.get('target_type') != 'file' or action.get('parameters') != {}:
        raise PermissionError('Unsupported lab operation')
    action_id, agent_id, digest = action.get('action_id'), action.get('agent_id'), action.get('target')
    if not isinstance(action_id, str) or not ACTION_RE.fullmatch(action_id):
        raise PermissionError('Invalid action identity')
    if not isinstance(agent_id, str) or not re.fullmatch(r'[0-9]{3,8}', agent_id) or agent_id == '000':
        raise PermissionError('Invalid agent identity')
    if not isinstance(digest, str) or not SHA_RE.fullmatch(digest):
        raise PermissionError('Invalid SHA256 target')
    _trusted_dir(base)
    _trusted_dir(vault)
    record = _load_allowlist(allowlist)
    name = record['relative_name']
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', name) or name in {'.', '..'}:
        raise PermissionError('Invalid lab filename')
    if (record['action_id'] != action_id or record['agent_id'] != agent_id
            or record['sha256'] != digest):
        raise PermissionError('Action not explicitly allowlisted')
    return base / name, vault / (action_id + '.quarantine'), digest


def execute_quarantine_file(action: dict, *, base: Path = BASE, vault: Path = VAULT, allowlist: Path = ALLOWLIST):
    source, destination, digest = _state(action, base=base, vault=vault, allowlist=allowlist)
    _trusted_file(source)
    if destination.exists() or destination.is_symlink():
        raise PermissionError('Quarantine state already exists')
    if _sha256(source) != digest:
        raise PermissionError('File content does not match signed target')
    os.replace(source, destination)
    try:
        _trusted_file(destination)
        if source.exists() or _sha256(destination) != digest:
            raise RuntimeError('Quarantine verification failed')
    except Exception:
        # Never overwrite a changed destination on failure.
        raise
    return {'action_id': action['action_id'], 'agent_id': action['agent_id'],
            'status': 'EXECUTED_UNVERIFIED', 'operation': 'quarantine_file',
            'sha256': digest}


def verify_quarantine_file(action: dict, *, base: Path = BASE, vault: Path = VAULT, allowlist: Path = ALLOWLIST):
    source, destination, digest = _state(action, base=base, vault=vault, allowlist=allowlist)
    _trusted_file(destination)
    return not source.exists() and not source.is_symlink() and _sha256(destination) == digest


def rollback_quarantine_file(action: dict, *, base: Path = BASE, vault: Path = VAULT, allowlist: Path = ALLOWLIST):
    source, destination, digest = _state(action, base=base, vault=vault, allowlist=allowlist)
    _trusted_file(destination)
    if source.exists() or source.is_symlink() or _sha256(destination) != digest:
        raise PermissionError('Rollback target occupied or modified')
    os.replace(destination, source)
    _trusted_file(source)
    if destination.exists() or _sha256(source) != digest:
        raise RuntimeError('Rollback verification failed')
    return {'action_id': action['action_id'], 'status': 'ROLLBACK_VERIFIED', 'operation': 'quarantine_file'}
