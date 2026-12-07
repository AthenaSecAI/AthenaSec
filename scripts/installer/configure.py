#!/usr/bin/env python3
"""Non-destructive AthenaSec Cortex configuration and reconciliation utility.

No installation, responder execution, firewall changes, service restart, or automatic
credential changes. Only --apply may update a backend .env after validation and consent.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import sys
import tempfile
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

IDS = {
    'block': 'CORTEX_BLOCK_IP_RESPONDER_ID',
    'unblock': 'CORTEX_UNBLOCK_IP_RESPONDER_ID',
    'verify': 'CORTEX_VERIFY_BLOCK_IP_RESPONDER_ID',
}
VAR = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)=(.*)$')
IDENT = re.compile(r'^[A-Za-z0-9_.:-]{1,256}$')


def read_env(path):
    values = {}
    if path.exists():
        for line in path.read_text(encoding='utf8').splitlines():
            match = VAR.match(line.strip())
            if match:
                value = match.group(2).strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                    value = value[1:-1]
                values[match.group(1)] = value
    return values


def resolve_key(env, secret_path):
    key = env.get('CORTEX_API_KEY', '').strip()
    if key:
        return key
    if secret_path.exists():
        return secret_path.read_text(encoding='utf8').strip()
    return ''


def url_allowed(url):
    try:
        p = urlsplit(url)
        return (p.scheme in ('http', 'https') and bool(p.hostname) and
                p.username is None and p.password is None and not p.fragment and
                p.path in ('', '/') and not p.query)
    except ValueError:
        return False


def cortex_get(url, key, route, ca_bundle=None, insecure=False):
    if not url_allowed(url):
        raise ValueError('Invalid Cortex base URL')
    if not key:
        raise ValueError('Missing Cortex API key')
    ctx = None
    if url.startswith('https://'):
        ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context(cafile=ca_bundle)
    req = Request(url.rstrip('/') + route, headers={'Authorization': 'Bearer ' + key, 'Accept': 'application/json'})
    try:
        with urlopen(req, context=ctx, timeout=10) as response:
            return json.load(response)
    except HTTPError as exc:
        raise ValueError(f'Cortex API returned HTTP {exc.code}') from None
    except (URLError, TimeoutError, ssl.SSLError) as exc:
        raise ValueError('Cortex API connection or certificate validation failed') from exc
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError('Cortex API returned invalid JSON') from exc


def enabled_responders(url, key, ca_bundle=None, insecure=False):
    # Cortex responder/type/ip lists organization-enabled responders for IP data.
    payload = cortex_get(url, key, '/api/responder/type/ip', ca_bundle, insecure)
    if not isinstance(payload, list):
        raise ValueError('Unexpected Cortex responder listing response')
    result = {}
    for item in payload:
        if not isinstance(item, dict):
            continue
        identifier = str(item.get('id', ''))
        if identifier and IDENT.fullmatch(identifier):
            result[identifier] = item
    return result


def print_status(env, candidates=None):
    print('Cortex URL:', 'configured' if env.get('CORTEX_URL') else 'MISSING')
    print('Cortex API key:', 'configured' if env.get('CORTEX_API_KEY') else 'missing in backend env (may exist in root-only secret store)')
    for label, name in IDS.items():
        value = env.get(name, '')
        state = 'MISSING' if not value else 'configured; API unverified'
        if value and candidates is not None:
            state = 'API-validated (enabled for IP)' if value in candidates else 'INVALID/UNAVAILABLE in Cortex'
        print(name + ':', state)
    print('NOTE: Responder availability does NOT prove firewall enforcement or safe rollback.')


def update_env(path, changes):
    if path.is_symlink():
        raise ValueError('Refusing to modify a symlink')
    if not path.is_file():
        raise ValueError('Backend .env does not exist; create it through the backend setup first')
    original = path.read_text(encoding='utf8')
    lines = original.splitlines(keepends=True)
    current = read_env(path)
    for name in changes:
        if current.get(name) and current[name] != changes[name]:
            raise ValueError(f'{name} already has a different value; refusing overwrite')
    if not changes:
        return None
    backup = path.with_name(path.name + '.bak-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    if backup.exists():
        raise ValueError('Backup path collision')
    shutil.copy2(path, backup)
    os.chmod(backup, 0o600)
    seen = set()
    new_lines = []
    for line in lines:
        m = VAR.match(line.strip())
        if m and m.group(1) in changes:
            name = m.group(1)
            if name not in seen:
                new_lines.append(name + '=' + changes[name] + '\n')
                seen.add(name)
        else:
            new_lines.append(line)
    for name, value in changes.items():
        if name not in seen:
            if new_lines and not new_lines[-1].endswith('\n'):
                new_lines.append('\n')
            new_lines.append(name + '=' + value + '\n')
    fd, tmp = tempfile.mkstemp(prefix='.athenasec-config-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf8') as f:
            f.writelines(new_lines)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return backup


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    for option in ('status', 'interactive', 'validate', 'dry-run', 'repair'):
        mode.add_argument('--' + option, action='store_true')
    p.add_argument('--component', choices=('cortex', 'backend'), default='cortex')
    p.add_argument('--backend-env', type=Path, default=Path('/opt/athenasec/platform/backend/.env'))
    p.add_argument('--cortex-key-file', type=Path, default=Path('/etc/athenasec/secrets/cortex/athenasec-service-api-key'))
    p.add_argument('--cortex-url', help='Override Cortex URL for read-only validation')
    p.add_argument('--ca-bundle', help='Trusted Cortex CA certificate path')
    p.add_argument('--insecure-local', action='store_true', help='Skip TLS verification ONLY for local Cortex endpoints')
    p.add_argument('--block-id')
    p.add_argument('--unblock-id')
    p.add_argument('--verify-id')
    p.add_argument('--apply', action='store_true', help='Apply approved, validated missing IDs to .env')
    args = p.parse_args(argv)
    try:
        env = read_env(args.backend_env)
        url = args.cortex_url or env.get('CORTEX_URL', '')
        key = resolve_key(env, args.cortex_key_file)
        candidates = None
        if args.insecure_local:
            hostname = urlsplit(url).hostname
            if hostname not in ('localhost', '127.0.0.1', '::1'):
                raise ValueError('--insecure-local only permits loopback Cortex URLs')
        if url and key:
            try:
                candidates = enabled_responders(url, key, args.ca_bundle, args.insecure_local)
            except ValueError as exc:
                print('Cortex API validation unavailable:', exc, file=sys.stderr)
                if args.validate or args.apply:
                    return 2
        else:
            if args.validate or args.apply:
                raise ValueError('Missing Cortex URL or API key; cannot validate responder IDs')
        print_status(env, candidates)
        if args.validate:
            return 0 if candidates is not None and all(env.get(name) in candidates for name in IDS.values()) else 2
        if args.status or (not args.interactive and not args.dry_run and not args.repair and not args.apply and not any((args.block_id, args.unblock_id, args.verify_id))):
            return 0
        selected = dict(zip(IDS.values(), (args.block_id, args.unblock_id, args.verify_id)))
        if args.interactive:
            for label, name in IDS.items():
                if not env.get(name) and not selected[name]:
                    selected[name] = input(f'Enter enabled Cortex {label} responder ID (blank to skip): ').strip() or None
        changes = {}
        for name, value in selected.items():
            if value is None:
                continue
            if not IDENT.fullmatch(value):
                raise ValueError(f'Invalid format for {name}')
            if candidates is None or value not in candidates:
                raise ValueError(f'{name} is not an API-verified, enabled IP responder')
            if env.get(name) and env[name] != value:
                raise ValueError(f'{name} already configured; refusing replacement')
            if not env.get(name):
                changes[name] = value
        # Prevent accidentally assigning the same responder to different actions.
        effective = {name: changes.get(name, env.get(name, '')) for name in IDS.values()}
        assigned = [value for value in effective.values() if value]
        if len(assigned) != len(set(assigned)):
            raise ValueError('Duplicate responder IDs across block/unblock/verify are not permitted')
        if not changes:
            print('No missing values selected. No changes made.')
            return 0
        print('Validated changes (IDs are non-secret):')
        for name, value in changes.items():
            print(' ', name, '=', value)
        if args.dry_run or args.repair and not args.apply:
            print('Dry-run/repair inspection only; no changes made.')
            return 0
        if not args.apply:
            print('Not applied. Use --apply and confirm interactively.')
            return 0
        if input('Apply to backend .env? Type APPLY: ').strip() != 'APPLY':
            print('Cancelled. No changes made.')
            return 1
        backup = update_env(args.backend_env, changes)
        print('Updated backend environment; backup:', backup)
        print('Backend restart NOT performed. Runtime readiness and firewall behavior remain UNVERIFIED.')
        return 0
    except (OSError, ValueError) as exc:
        print('ERROR:', exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
