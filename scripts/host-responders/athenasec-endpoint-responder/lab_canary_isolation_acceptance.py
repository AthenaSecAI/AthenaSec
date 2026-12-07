#!/usr/bin/env python3
"""Real, opt-in, bounded isolation through installed controller + independent systemd watchdog.

IMPORTANT: This is a host-only disposable-canary test, NOT Cortex policy authorization
or a Wazuh agent action. The global AthenaSec backend kill switch stays false.
"""
from __future__ import annotations
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

EP = Path('/opt/athenasec/scripts/host-responders/athenasec-endpoint-responder')
sys.path.insert(0, str(EP))
import lab_isolation_controller as controller

ROOT = Path('/var/lib/athenasec/host-isolation-canary')
CANARY = 'athenasec-isolation-canary'
NETWORK = 'athenasec-isolation-canary-net'
ENV = Path('/opt/athenasec/platform/backend/.env')


def docker(*args):
    return subprocess.check_output(['/usr/bin/docker', *args],text=True,timeout=25)


def inspect_canary():
    data=json.loads(docker('inspect',CANARY))
    if len(data)!=1 or not isinstance(data[0],dict):
        raise PermissionError('Canary not uniquely identified')
    return data[0]


def connected(info):
    return NETWORK in ((info.get('NetworkSettings') or {}).get('Networks') or {})


def preflight(confirm):
    if confirm!='--confirm-disposable-canary-only':
        raise PermissionError('Operator confirmation required')
    if os.geteuid()!=0:
        raise PermissionError('Root required')
    env=ENV.read_text().splitlines()
    for name in ('AUTONOMOUS_RESPONSE_ENABLED','ATHENASEC_ENDPOINT_DISPATCH_ENABLED'):
        if name+'=false' not in env:
            raise PermissionError('Live backend execution must remain disabled')
    subprocess.run(['/bin/systemctl','is-active','--quiet','athenasec-canary-isolation-recovery.timer'],check=True,timeout=10)
    info=inspect_canary()
    if (info.get('Name')!='/'+CANARY or not info.get('State',{}).get('Running')
        or info.get('HostConfig',{}).get('Privileged') is not False
        or set((info.get('NetworkSettings') or {}).get('Networks') or {})!={NETWORK}):
        raise PermissionError('Unexpected canary identity or network attachment')
    network=json.loads(docker('network','inspect',NETWORK))
    if (len(network)!=1 or network[0].get('Name')!=NETWORK
        or network[0].get('Driver')!='bridge' or network[0].get('Internal') is not True
        or set(network[0].get('Containers') or {})!={info['Id']}):
        raise PermissionError('Canary network is not exclusive and internal')
    return info['Id']


def run(confirm):
    before=preflight(confirm)
    controller.CONTAINER=CANARY  # override only within this one-off test process
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    controller._secure_dir(ROOT)
    action_id='PACT-CANARY-'+secrets.token_hex(12)
    state=ROOT/('run-'+secrets.token_hex(12))
    state.mkdir(mode=0o700)
    allowlist=state/'allowlist.json'
    record={'action_id':action_id,'agent_id':'001','container':CANARY,
            'network':NETWORK,'duration_minutes':1}
    fd=os.open(allowlist,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as out:
        json.dump(record,out,sort_keys=True)
        out.write('\n')
        out.flush()
        os.fsync(out.fileno())
    action={'action':'isolate_host','action_id':action_id,'agent_id':'001',
            'target_type':'endpoint','target':CANARY,'parameters':{'duration_minutes':1}}
    isolated=False
    try:
        receipt=controller.isolate(action=action,allowlist=allowlist,
                                   state_dir=state,enabled=True)
        isolated=True
        if (receipt['status']!='ENDPOINT_VERIFIED' or inspect_canary()['Id']!=before
            or connected(inspect_canary())):
            raise RuntimeError('Independent canary isolation verification failed')
        print('PASS: Installed host controller isolated the exact canary',flush=True)
        print('Action receipt:',json.dumps(receipt,sort_keys=True),flush=True)
        print('Waiting for the independent systemd expiry timer to restore the canary',flush=True)
        deadline=time.monotonic()+140
        while time.monotonic()<deadline:
            info=inspect_canary()
            if info['Id']!=before:
                raise RuntimeError('Container identity changed during recovery')
            record=json.loads((state/(action_id+'.json')).read_text())
            if connected(info) and record.get('state')=='RESTORED':
                print('PASS: Independent watchdog restored recorded canary network',flush=True)
                print('PASS: Restoration recorded durably',flush=True)
                return 0
            time.sleep(3)
        raise TimeoutError('Independent expiry timer failed to restore canary')
    finally:
        # Safety net on normal exits/interrupts; independently scheduled recovery
        # remains present for crashes or abrupt process termination.
        try:
            info=inspect_canary()
            if info['Id']==before and not connected(info):
                import lab_isolation_expiry as expiry
                expiry.CONTAINER=CANARY
                expiry.reconcile_expired(state_dir=state,now=int(time.time())+3600)
                if not connected(inspect_canary()):
                    docker('network','connect',NETWORK,CANARY)
                print('SAFETY: Immediate fallback restoration attempted',flush=True)
        except Exception as error:
            print('ALERT: Automatic restoration could not be confirmed:',type(error).__name__,file=sys.stderr)


if __name__=='__main__':
    raise SystemExit(run(sys.argv[1] if len(sys.argv)==2 else ''))
