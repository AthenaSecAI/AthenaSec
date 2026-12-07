"""Bounded Linux investigation collection with no commands supplied by a case."""

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import time
from dataclasses import asdict

from enrolled_process import boot_id, observe
from enrolled_session import observe_session


def _run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True, timeout=8).stdout


def asset_context():
    """Return kernel and boot identity without passing configuration or secrets."""
    kernel = os.uname()
    interfaces = json.loads(_run("/usr/sbin/ip", "-j", "address", "show"))
    addresses = sorted({
        str(ipaddress.ip_address(address["local"]))
        for interface in interfaces for address in interface["addr_info"]
        if address.get("family") in {"inet", "inet6"}
    })
    if not addresses or len(addresses) > 128:
        raise PermissionError("Bounded interface evidence is unavailable")
    return {"kernel": kernel.sysname, "release": kernel.release, "architecture": kernel.machine,
            "boot_id": boot_id(), "observed_at": int(time.time()), "addresses": addresses}


def telemetry():
    """Report a bounded Linux resource snapshot without command arguments or user data."""
    from pathlib import Path

    uptime = float(Path("/proc/uptime").read_text().split()[0])
    fields = {"MemTotal", "MemAvailable"}
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, separator, raw = line.partition(":")
        if separator and key in fields:
            value, unit = raw.split()
            if unit != "kB":
                raise ValueError("Unexpected kernel memory counter unit")
            memory[key] = int(value) * 1024
    if set(memory) != fields or not 0 <= memory["MemAvailable"] <= memory["MemTotal"]:
        raise ValueError("Incomplete kernel memory counters")
    return {"boot_id": boot_id(), "observed_at": int(time.time()), "uptime_seconds": int(uptime),
            "load_average": list(os.getloadavg()), "memory_bytes": memory}


def process_context(pid, *, allowed_uids, protected_uids):
    target = observe(pid)
    if target.uid not in allowed_uids or target.uid in protected_uids or target.uid != target.login_uid:
        raise PermissionError("Process outside enrolled investigation scope")
    return asdict(target)


def session_context(session_id, *, allowed_uids, protected_uids):
    target = observe_session(session_id)
    if target.uid not in allowed_uids or target.uid in protected_uids:
        raise PermissionError("Session outside enrolled investigation scope")
    return asdict(target)


def journal_evidence(unit, *, approved_units, since, count=20, now=None):
    """Return bounded record metadata and message hashes for an approved unit."""
    if not isinstance(unit, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,120}\.service", unit):
        raise ValueError("A systemd service identity is required")
    if unit not in approved_units:
        raise PermissionError("Systemd service is outside the authorized investigation scope")
    current = int(time.time()) if now is None else now
    if (type(since) is not int or not 0 <= current - since <= 3600
            or type(count) is not int or not 1 <= count <= 50):
        raise ValueError("Report window or record limit is outside scope")
    output = _run(
        "/usr/bin/journalctl", "--no-pager", "--output=json", "--no-hostname", "--lines", str(count),
        "--output-fields", "MESSAGE,PRIORITY,_BOOT_ID,_SYSTEMD_UNIT",
        "--since", f"@{since}", "--until", f"@{current}", f"_SYSTEMD_UNIT={unit}",
    )
    if len(output) > 1024 * 1024:
        raise ValueError("Journal evidence exceeds the collection bound")
    records = []
    for line in output.splitlines():
        record = json.loads(line)
        if record["_SYSTEMD_UNIT"] != unit:
            raise PermissionError("Journal evidence belongs to a different service")
        event_time = int(record["__REALTIME_TIMESTAMP"])
        if not since <= event_time // 1_000_000 <= current:
            raise PermissionError("Journal record time is outside the approved window")
        message = record.get("MESSAGE")
        digest = hashlib.sha256(message.encode()).hexdigest() if isinstance(message, str) else None
        priority = str(record.get("PRIORITY", ""))
        records.append({
            "unit": unit, "timestamp_usec": event_time,
            "priority": int(priority) if priority in tuple(map(str, range(8))) else None,
            "message_sha256": digest,
        })
    if len(records) > count:
        raise ValueError("Journal result exceeded the approved record limit")
    return records


def file_context(directory, name, *, approved_names):
    from enrolled_quarantine import observe_file

    if name not in approved_names:
        raise PermissionError("File is outside the authorized evidence inventory")
    return asdict(observe_file(directory, name))


def account_context(expected, *, enrolled, protected_uids):
    from enrolled_local_account import observe_account_status

    return {"account_id": expected.enrollment_id, "uid": expected.uid,
            **observe_account_status(expected, enrolled=enrolled, protected_uids=protected_uids)}


COLLECTION_OPS = {
    "get_asset_context": set(),
    "capture_telemetry": set(),
    "get_logs": {"unit", "since", "count"},
}


def dispatch_collection(action, *, config):
    """Return only the environment and journal slices opted into for this asset."""
    profile = config.get("collection")
    if not isinstance(profile, dict) or set(profile) != {"asset_context", "journal_units"}:
        raise PermissionError("Endpoint evidence collection is not enrolled")
    operation = action["operation"]
    target = action["target"]
    if operation == "get_logs":
        units = profile["journal_units"]
        if not isinstance(units, list) or len(units) > 64:
            raise PermissionError("Enrolled journal scope is invalid")
        evidence = journal_evidence(target["unit"], approved_units=units, since=target["since"], count=target["count"])
    else:
        if profile["asset_context"] is not True:
            raise PermissionError("Endpoint telemetry is outside this enrollment")
        evidence = telemetry() if operation == "capture_telemetry" else asset_context()
    identity = {key: action[key] for key in ("action_id", "asset_id", "agent_id", "investigation_id")}
    return {**identity, "status": "OBSERVED", "evidence": evidence}
