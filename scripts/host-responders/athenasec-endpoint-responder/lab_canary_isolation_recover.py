#!/usr/bin/env python3
"""Independent systemd recovery of disposable *canary-only* isolation records.

It does not select a network or an endpoint: the root-owned record pins both.
The production endpoint's recovery timer is not modified.
"""
from __future__ import annotations
import os
import sys
from pathlib import Path

EP = Path('/opt/athenasec/scripts/host-responders/athenasec-endpoint-responder')
sys.path.insert(0, str(EP))
import lab_isolation_expiry as expiry

ROOT = Path('/var/lib/athenasec/host-isolation-canary')
CANARY = 'athenasec-isolation-canary'


def run():
    if os.geteuid() != 0:
        raise PermissionError('Recovery must be root')
    expiry._secure_dir(ROOT)
    expiry.CONTAINER = CANARY  # local module scope, never edits production source
    changed=[]
    for directory in sorted(ROOT.glob('run-*')):
        if not directory.is_dir() or directory.is_symlink():
            raise PermissionError('Unexpected canary state path')
        expiry._secure_dir(directory)
        changed.extend(expiry.reconcile_expired(state_dir=directory))
    return changed


if __name__ == '__main__':
    import json
    print(json.dumps({'restored_canary_actions':run()}))
