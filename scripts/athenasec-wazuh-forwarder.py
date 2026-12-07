#!/usr/bin/env python3
"""Lab-scoped Wazuh alert forwarder for AthenaSec."""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path("/opt/athenasec")
SOURCE = Path("/var/ossec/logs/alerts/alerts.json")
STATE = ROOT / "testing/evidence/wazuh-forwarder-state.json"
URL = "http://127.0.0.1:8010/api/v1/integrations/wazuh/alerts"

def log(message):
    print(message, flush=True)

def save_state(inode, offset):
    tmp = STATE.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"inode": inode, "offset": offset}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE)

def submit(alert, key):
    request = urllib.request.Request(
        URL,
        data=json.dumps(alert).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-AthenaSec-Integration-Key": key,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({})
    )
    with opener.open(request, timeout=180) as response:
        if response.status != 200:
            raise RuntimeError("Unexpected HTTP status")
        result = json.load(response)
    expected = "wazuh:" + str(alert["id"])
    if result.get("alert_id") != expected:
        raise RuntimeError("Backend alert identity mismatch")
    return result

def main():
    key = os.environ.get("ATHENASEC_WAZUH_INGEST_KEY", "")
    if not key:
        raise RuntimeError("Wazuh integration key not configured")
    if not SOURCE.is_file():
        raise RuntimeError("Wazuh alerts file unavailable")

    stat = SOURCE.stat()
    if STATE.exists():
        cursor = json.loads(STATE.read_text())
        inode = cursor["inode"]
        offset = cursor["offset"]
    else:
        inode = stat.st_ino
        offset = stat.st_size
        save_state(inode, offset)
        log("Starting at current EOF; historical alerts excluded")

    log("AthenaSec lab Wazuh forwarder started (agent 001)")

    while True:
        try:
            stat = SOURCE.stat()

            if inode != stat.st_ino or offset > stat.st_size:
                inode = stat.st_ino
                offset = 0
                save_state(inode, offset)

            with SOURCE.open("rb") as f:
                f.seek(offset)
                while True:
                    line = f.readline()
                    if not line:
                        break
                    if not line.endswith(b"\n"):
                        break

                    next_offset = f.tell()

                    try:
                        alert = json.loads(line)
                    except (ValueError, UnicodeError):
                        offset = next_offset
                        save_state(inode, offset)
                        continue

                    agent = alert.get("agent") or {}
                    rule = alert.get("rule") or {}

                    try:
                        level = int(rule.get("level", 0))
                    except (TypeError, ValueError):
                        level = 0

                    if str(agent.get("id")) != "001" or level < 5:
                        offset = next_offset
                        save_state(inode, offset)
                        continue

                    alert_id = str(alert.get("id", ""))
                    if not alert_id:
                        offset = next_offset
                        save_state(inode, offset)
                        continue

                    try:
                        result = submit(alert, key)
                    except Exception as exc:
                        log(
                            f"RETRY alert={alert_id} "
                            f"error={type(exc).__name__}"
                        )
                        break

                    log(
                        f"INGESTED alert={alert_id} "
                        f"incident={result.get('incident_id')} "
                        f"status={result.get('status')}"
                    )
                    offset = next_offset
                    save_state(inode, offset)

        except Exception as exc:
            log(f"ERROR {type(exc).__name__}")

        time.sleep(2)

if __name__ == "__main__":
    main()
