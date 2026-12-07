"""Owner-run, read-only acceptance observer for the fixed native Ubuntu test path."""
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path
from socket import gethostname
from urllib.parse import urlparse

import httpx
import psycopg
from dotenv import dotenv_values

from app.schemas import ActionPolicyDocument
from app.services.cortex.cortex_client import HttpCortexClient
from app.services.cortex.cortex_config import probe_ip_responder_inventory
from app.services.cortex.host_input_binding import native_manager_host
from app.services.http_tls import tls_verify
from app.services.policy.action_catalogue import block_target_in_scope, ip_policy_match, target_is_protected
from app.tools.wazuh_alert_parser import parse_wazuh_alert

BACKEND = Path("/opt/athenasec/platform/backend")
NETWORK = "athenasec-e2e-test-net"
SOURCE_CONTAINER = "athenasec-cortex-disposable-source"
SOURCE = "198.18.0.10"
LISTENER = "198.18.0.1"
PORT = 22
ROLE_ENV = {
    "block_ip": "CORTEX_BLOCK_IP_RESPONDER_ID",
    "verify_block_ip": "CORTEX_VERIFY_BLOCK_IP_RESPONDER_ID",
    "unblock_ip": "CORTEX_UNBLOCK_IP_RESPONDER_ID",
}
PROBE = """import socket, sys
with socket.socket() as client:
    client.settimeout(2)
    client.bind(('198.18.0.10', 0))
    try:
        client.connect(('198.18.0.1', 22))
        sys.exit(0 if client.recv(32).startswith(b'SSH-') else 3)
    except TimeoutError:
        sys.exit(2)
    except OSError:
        sys.exit(3)
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def document(blob):
    return json.loads(blob) if isinstance(blob, str) else blob


def command(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=8, check=True).stdout


def source_pid():
    network, = json.loads(command("/usr/bin/docker", "network", "inspect", NETWORK))
    source, = json.loads(command("/usr/bin/docker", "inspect", "--type=container", SOURCE_CONTAINER))
    identity = source["Id"]
    pid = source["State"]["Pid"]
    require(network["Name"] == NETWORK and network["Internal"] is True
            and network["Driver"] == "bridge" and network["Scope"] == "local"
            and any(item.get("Subnet") == "198.18.0.0/24" and item.get("Gateway") == LISTENER
                    for item in network["IPAM"]["Config"]), "fixed private bridge not verified")
    require(source["State"]["Running"] is True and type(pid) is int and pid > 1
            and set(source["NetworkSettings"]["Networks"]) == {NETWORK}
            and source["HostConfig"]["Privileged"] is False
            and source["HostConfig"]["ReadonlyRootfs"] is True
            and "ALL" in (source["HostConfig"]["CapDrop"] or [])
            and any(option.startswith("no-new-privileges") for option in source["HostConfig"]["SecurityOpt"] or [])
            and source["Config"]["User"] == "65534:65534"
            and network["Containers"][identity]["IPv4Address"] == f"{SOURCE}/24",
            "disposable source namespace not verified")
    host_ns = command("/usr/bin/sudo", "-n", "/usr/bin/readlink", "/proc/1/ns/net")
    source_ns = command("/usr/bin/sudo", "-n", "/usr/bin/readlink", f"/proc/{pid}/ns/net")
    require(source_ns.startswith("net:[") and host_ns.startswith("net:[") and source_ns != host_ns,
            "source must be in a separate network namespace")
    return pid


def connectivity(expected, pid):
    require(source_pid() == pid, "disposable source was replaced during acceptance")
    probe = subprocess.run([
        "/usr/bin/sudo", "-n", "/usr/bin/nsenter", "--target", str(pid), "--net", "--",
        "/usr/bin/python3", "-I", "-c", PROBE,
    ], capture_output=True, timeout=8, check=False)
    require(probe.returncode == expected, f"independent TCP/SSH probe returned {probe.returncode}, expected {expected}")


def contains_source():
    snap = json.loads(command("/usr/bin/sudo", "-n", "/usr/sbin/nft", "-j", "list", "table", "ip", "athenasec"))
    chains = [entry["chain"] for entry in snap["nftables"] if "chain" in entry]
    rules = [entry["rule"] for entry in snap["nftables"] if "rule" in entry]
    sets = [entry["set"] for entry in snap["nftables"] if "set" in entry]
    require(len(chains) == len(rules) == len(sets) == 1 and
            all(chains[0].get(key) == value for key, value in {
                "family": "ip", "table": "athenasec", "name": "input", "hook": "input",
                "policy": "accept", "type": "filter", "prio": -10,
            }.items()) and rules[0].get("chain") == "input" and rules[0]["expr"] == [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                           "right": "@blocked_ips"}},
                {"drop": None},
            ] and sets[0]["name"] == "blocked_ips" and sets[0]["type"] == "ipv4_addr",
            "native managed INPUT rule could not be verified")
    entries = [entry if isinstance(entry, str) else entry.get("elem", {}).get("val")
               for entry in sets[0].get("elem", [])]
    return ipaddress.ip_address(SOURCE) in {ipaddress.ip_address(entry) for entry in entries}


def policy_preflight(db):
    version, raw = db.execute(
        "SELECT version, document FROM action_policy_versions ORDER BY version DESC LIMIT 1"
    ).fetchone()
    policy = ActionPolicyDocument.model_validate({**document(raw), "version": version, "is_default": False})
    rule, = [entry for entry in policy.whitelist if entry.action == "block_ip"]
    require(rule.enabled and rule.mode == "automatic" and rule.limits is not None
            and rule.limits.default_minutes is not None and 1 <= rule.limits.default_minutes <= 5
            and rule.limits.max_minutes is not None and 1 <= rule.limits.max_minutes <= 5
            and rule.limits.min_risk >= 50
            and SOURCE in (policy.authorized_block_targets or [])
            and block_target_in_scope(policy, SOURCE)
            and ip_policy_match(policy, SOURCE) is None and not target_is_protected(SOURCE, policy.never_block),
            "the exact benchmark source and bounded automatic block must already be published")
    registry, = db.execute("SELECT payload FROM target_protection_state LIMIT 1").fetchone()
    protected = document(registry)
    require(not any(ipaddress.ip_address(SOURCE) in ipaddress.ip_network(value, strict=False)
                    for field in ("protected_ips", "allowlisted_ips") for value in protected.get(field, [])),
            "the source is protected by target policy")
    for raw, in db.execute("SELECT payload FROM containment_expiries WHERE status <> 'COMPLETED'"):
        network = ipaddress.ip_network(document(raw)["target"], strict=False)
        require(ipaddress.ip_address(SOURCE) not in network, "an unresolved overlapping containment exists")
    uncertain, = db.execute("""
        SELECT EXISTS (
            SELECT 1 FROM response_actions a JOIN proposed_actions p USING (proposed_action_id)
            LEFT JOIN containment_expiries e USING (response_action_id)
            LEFT JOIN cortex_dispatches d USING (response_action_id)
            WHERE e.response_action_id IS NULL AND p.payload::jsonb->>'target' = %s
              AND p.payload::jsonb->>'action_type' = 'block_ip'
              AND (a.status IN ('started', 'completed') OR d.response_action_id IS NOT NULL)
        )
    """, (SOURCE,)).fetchone()
    require(not uncertain, "a previous unresolved Cortex dispatch needs review")
    return version, rule.limits.min_risk


def fresh_evidence(db, start, hostname, risk_floor):
    packets, triggers = [], []
    rows = db.execute("""
        SELECT w.alert_id, w.original_event, i.payload
        FROM wazuh_delivery_receipts w JOIN investigations i USING (alert_id)
        WHERE w.received_at >= %s AND w.completed_at IS NOT NULL AND (
          w.original_event::jsonb #>> '{data,srcip}' = %s OR
          w.original_event::jsonb #>> '{_source,data,srcip}' = %s
        ) ORDER BY w.received_at, w.alert_id LIMIT 150
    """, (start, SOURCE, SOURCE))
    for alert_id, original, snapshot in rows:
        alert = parse_wazuh_alert(document(original))
        metadata = alert.metadata
        if alert.alert_id != alert_id or metadata.get("source_ip") != SOURCE or not native_manager_host(metadata, hostname):
            continue
        try:
            observed_at = datetime.fromisoformat(metadata["timestamp"])
        except (KeyError, TypeError, ValueError):
            continue
        if observed_at.tzinfo is None or not start <= observed_at <= datetime.now(timezone.utc) + timedelta(seconds=5):
            continue
        packet = metadata.get("network_observation") or {}
        if (packet.get("destination_ip") == LISTENER and str(packet.get("destination_port")) == str(PORT)
                and packet.get("transport_protocol") == "tcp"):
            packets.append((str(packet.get("source_port")), observed_at))
        evidence = document(snapshot)
        if (metadata.get("decoder_name") == "sshd" and metadata.get("rule_id") in {"5712", "5720"}
                and (evidence.get("ml_prediction") or {}).get("classification") == "brute_force"
                and (evidence.get("analysis") or {}).get("classification") == "brute_force"
                and (evidence.get("analysis_verification") or {}).get("verified") is True
                and (evidence.get("evidence_sufficiency") or {}).get("sufficient") is True
                and (evidence.get("risk_assessment") or {}).get("score", 0) >= risk_floor
                and evidence.get("incident_id") and evidence.get("investigation_id")):
            triggers.append((evidence, str(metadata.get("source_port")), observed_at))
    matching = [
        (evidence, port) for evidence, port, event_at in triggers
        if port != "None" and any(
            packet_port == port and abs((packet_at - event_at).total_seconds()) <= 5
            for packet_port, packet_at in packets
        )
    ]
    return matching


def response_history(db, evidence, version):
    rows = db.execute("""
        SELECT a.response_action_id, a.status, r.status, r.payload, v.status, v.payload,
               e.status, e.due_at, b.status, b.payload, d.responder_id, d.job_id
        FROM proposed_actions p JOIN response_actions a USING (proposed_action_id)
        LEFT JOIN action_results r USING (response_action_id)
        LEFT JOIN action_verifications v USING (response_action_id)
        LEFT JOIN containment_expiries e USING (response_action_id)
        LEFT JOIN action_rollbacks b ON b.response_action_id = a.response_action_id
          AND b.verification_id = v.verification_id
        LEFT JOIN cortex_dispatches d ON d.response_action_id = a.response_action_id
        WHERE p.investigation_id = %s AND a.incident_id = %s AND a.approval_id IS NULL
          AND p.payload::jsonb->>'target' = %s AND p.payload::jsonb->>'target_type' = 'ip'
          AND p.payload::jsonb->>'action_type' = 'block_ip' AND EXISTS (
            SELECT 1 FROM incident_policy_decisions q WHERE q.proposed_action_id = p.proposed_action_id
              AND q.outcome = 'AUTO_ALLOWED' AND q.payload::jsonb->>'action_policy_version' = %s
          )
    """, (evidence["investigation_id"], evidence["incident_id"], SOURCE, str(version))).fetchall()
    require(len(rows) <= 1, "duplicate response or verification records")
    if not rows:
        return None
    names = ("action", "action_status", "result_status", "result", "verification_status", "verification",
             "expiry", "due_at", "rollback_status", "rollback", "dispatch_responder", "dispatch_job")
    row = dict(zip(names, rows[0], strict=True))
    for field in ("result", "verification", "rollback"):
        row[field] = (document(row[field]) or {}).get("details", {})
    return row


def check_cortex(history, clients, *, restored):
    terminal = history["result"].get("cortex_result", {})
    verification = history["verification"]
    reports = [
        ("block_ip", terminal.get("cortex_job_id"), history["result"].get("responder_id"), True),
        ("verify_block_ip", verification.get("cortex_job_id"), verification.get("responder_id"), True),
    ]
    require(history["dispatch_job"] == reports[0][1] and history["dispatch_responder"] == reports[0][2],
            "accepted dispatch does not match the saved block receipt")
    if restored:
        rollback = history["rollback"]
        closure = rollback.get("restoration_verification", {})
        require(closure.get("status") == "SUCCESS" and closure.get("initiation") == "scheduled"
                and datetime.fromisoformat(closure["observed_at"]) >= history["due_at"],
                "scheduled restoration and its independent verification were not recorded")
        reports.extend([
            ("unblock_ip", rollback.get("cortex_result", {}).get("cortex_job_id"), rollback.get("responder_id"), False),
            ("verify_block_ip", closure.get("cortex_job_id"), closure.get("responder_id"), False),
        ])
    jobs = [job for _, job, _, _ in reports]
    require(all(jobs) and len(set(jobs)) == len(jobs), "missing or reused Cortex job identities")
    for operation, job, responder, blocked in reports:
        client = clients[operation]
        require(responder == client.responder_id, "wrong configured Cortex role")
        report = client.read_job_report(job, SOURCE, action=operation)
        require(report is not None and report["full"]["blocked"] is blocked, "Cortex terminal state does not match")
    print("Verified Cortex jobs", *jobs, flush=True)


def accept():
    require(os.getuid() != 0 and Path.cwd() == BACKEND, "run through the numbered script as seif")
    supplied = {key: value for key, value in dotenv_values(BACKEND / ".env").items() if value is not None}
    for key in ("CORTEX_URL", "CORTEX_API_KEY", "CORTEX_CA_BUNDLE", "CORTEX_VERIFY_SSL", *ROLE_ENV.values()):
        if key in supplied:
            os.environ[key] = supplied[key]
    dsn = supplied["ATHENASEC_DATABASE_URL"]
    require(urlparse(dsn).hostname in {"127.0.0.1", "localhost", None}, "database must be local")
    verify = tls_verify("CORTEX")
    require(verify is not False and supplied["CORTEX_URL"].startswith("https://"), "verified Cortex HTTPS required")
    require(probe_ip_responder_inventory()["status"] == "listed", "configured Cortex roles are not all registered")
    with httpx.Client(trust_env=False, timeout=5, follow_redirects=False) as local:
        response = local.get("http://127.0.0.1:8010/api/v1/runtime/status")
        response.raise_for_status()
        runtime = response.json()
    require(runtime["response_mode"] == "AUTONOMOUS" and runtime["effective_execution_enabled"] is True
            and runtime["cortex_execution_possible"] is True, "audited runtime is not ready for automatic execution")
    command("/usr/bin/systemctl", "is-active", "--quiet", "athenasec-containment-expiry.service")
    with httpx.Client(verify=verify, trust_env=False, timeout=8, follow_redirects=False) as transport:
        clients = {name: HttpCortexClient(supplied["CORTEX_URL"], supplied["CORTEX_API_KEY"], supplied[var],
                                         http_client=transport, require_job_identity=True)
                   for name, var in ROLE_ENV.items()}
        with psycopg.connect(dsn, autocommit=True, options="-c default_transaction_read_only=on -c statement_timeout=5000",
                             connect_timeout=3) as db:
            version, floor = policy_preflight(db)
            pid = source_pid()
            require(not contains_source(), "benchmark source is already in the managed set")
            connectivity(0, pid)
            start, = db.execute("SELECT CURRENT_TIMESTAMP").fetchone()
            print(f"Armed for 8 minutes. Policy {version}. Waiting for owner-authorized native SSH evidence "
                  f"from {SOURCE} to {LISTENER}:{PORT}, Manager 000.", flush=True)
            first = None
            end = time.monotonic() + 480
            while time.monotonic() < end and first is None:
                for evidence, _ in fresh_evidence(db, start, gethostname(), floor):
                    row = response_history(db, evidence, version)
                    if row is not None and row["action_status"] == "failed":
                        raise RuntimeError(f"Cortex dispatch failed for {row['action']}")
                    if (row is not None and row["result_status"] == "completed"
                            and row["verification_status"] == "SUCCESS" and row["expiry"] == "PENDING"):
                        first = (evidence, row)
                        break
                if first is None:
                    time.sleep(1)
            require(first is not None, "fresh verified Manager 000 containment was not observed")
            evidence, active = first
            subprocess.run(["/usr/bin/sudo", "-v"], check=True)
            require(contains_source(), "source was not present on actual Ubuntu INPUT")
            connectivity(2, pid)
            check_cortex(active, clients, restored=False)
            print(f"Verified containment {active['action']} due at {active['due_at']}", flush=True)
            end = time.monotonic() + 540
            while time.monotonic() < end:
                row = response_history(db, evidence, version)
                require(row is not None and row["action"] == active["action"], "response identity changed")
                if row["expiry"] == "FAILED":
                    raise RuntimeError("automatic restoration requires reconciliation")
                if row["expiry"] == "COMPLETED":
                    require(row["rollback_status"] == "completed" and not contains_source(),
                            "restoration did not clear the actual managed INPUT set")
                    connectivity(0, pid)
                    check_cortex(row, clients, restored=True)
                    print(f"PASS: Manager 000 native isolation of source traffic and automatic restored SSH reachability. "
                          f"Incident {evidence['incident_id']}; investigation {evidence['investigation_id']}.")
                    return
                time.sleep(2)
            raise RuntimeError("automatic restoration was not independently confirmed within the window")


if __name__ == "__main__":
    try:
        accept()
    except (KeyboardInterrupt, RuntimeError) as exc:
        raise SystemExit(f"Acceptance incomplete: {exc or 'interrupted'}. Preserve records and use the authorized recovery path.")
    except Exception as exc:
        raise SystemExit(f"Acceptance incomplete: {type(exc).__name__}. Preserve records and review service health.")
