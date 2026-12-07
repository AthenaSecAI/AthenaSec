"""Read the failed host IP expiry's current local firewall membership without dispatching."""

import ipaddress
import json
import os
from pathlib import Path
import subprocess

import psycopg

WORKER = "AthenaSec_UnblockIP_1_0"
LOCAL_IMAGE = "athenasec/host-ip-responder:1.0"
MANIFEST = Path("/opt/athenasec/scripts/strangebee-docker/prod1-cortex/cortex/neurons/responders/responders.json")


def local_membership(payload, target):
    sets = [
        item["set"] for item in payload["nftables"] if isinstance(item, dict) and "set" in item
        and all(item["set"].get(key) == value for key, value in {
            "family": "ip", "table": "athenasec", "name": "blocked_ips", "type": "ipv4_addr",
        }.items())
    ]
    if len(sets) != 1:
        raise ValueError("The dedicated IPv4 enforcement set could not be identified.")
    members = set()
    for item in sets[0].get("elem", []):
        if isinstance(item, dict):
            item = item.get("elem", {}).get("val")
        if not isinstance(item, str):
            raise ValueError("The enforcement set contains an unsupported element.")
        members.add(ipaddress.IPv4Address(item))
    return target in members


def main():
    if os.geteuid() != 0:
        raise SystemExit("Local sudo authentication is required to observe the nftables set.")
    pid = int(subprocess.check_output(
        ["/usr/bin/systemctl", "show", "--value", "-p", "MainPID", "athenasec-backend.service"],
        text=True,
    ))
    if pid <= 1:
        raise ValueError("The production backend is inactive.")
    environment = dict(
        item.split(b"=", 1) for item in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0") if b"=" in item
    )
    dsn = environment[b"ATHENASEC_DATABASE_URL"].decode()
    with psycopg.connect(dsn, connect_timeout=5, options="-c default_transaction_read_only=on -c statement_timeout=5000") as db:
        records = db.execute("""
            SELECT DISTINCT ce.payload::jsonb->>'target'
            FROM containment_expiries ce
            JOIN action_rollbacks ar ON ar.response_action_id = ce.payload::jsonb->>'response_action_id'
            WHERE ce.status = 'FAILED' AND ar.status = 'completed'
              AND ar.payload::jsonb #>> '{details,cortex_result,workerDefinitionId}' = %s
        """, (WORKER,)).fetchall()
    if len(records) != 1:
        raise ValueError("Expected one failed expiry linked to the dedicated local IPv4 responder.")
    target = ipaddress.IPv4Address(records[0][0])
    responders = json.loads(MANIFEST.read_bytes())
    expected_roles = {"AthenaSec_BlockIP", "AthenaSec_UnblockIP", "AthenaSec_VerifyBlockIP"}
    installed_roles = {item.get("name") for item in responders if item.get("dockerImage") == LOCAL_IMAGE}
    if not expected_roles.issubset(installed_roles):
        raise ValueError("The current responder inventory does not identify the dedicated local host path.")

    output = subprocess.check_output(
        ["/usr/sbin/nft", "-j", "list", "set", "ip", "athenasec", "blocked_ips"],
        timeout=10, stderr=subprocess.DEVNULL,
    )
    state = "present" if local_membership(json.loads(output), target) else "absent"
    print(f"Failed expiry target in the dedicated local IPv4 enforcement set: {state}.")
    print("The failed obligation and its audit history were preserved.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"Read-only containment observation unavailable ({type(error).__name__}).") from None
