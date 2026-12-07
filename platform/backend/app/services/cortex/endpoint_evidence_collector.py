"""Read independent evidence from the isolated Wazuh test endpoint."""

import hashlib
import json
import re
import subprocess

CONTAINER = "athenasec-endpoint-lab-v2"
ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")


def collect_endpoint_evidence(action_id):
    if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
        raise PermissionError("Invalid action ID")

    script = r'''
import json
import runpy
from pathlib import Path
import stat


def require(condition, message):
    if not condition:
        raise PermissionError(message)


action_id = __import__("sys").argv[1]
base = Path("/etc/athenasec/secrets/endpoint")
allowlist = json.loads((base / "lab-process-allowlist.json").read_text())

require(allowlist["agent_id"] == "001", "Unexpected endpoint identity")
require(allowlist["approved_action_id"] == action_id, "Unexpected approved action identity")

pid = allowlist["pid"]
expected_start = str(allowlist["starttime"])
require(type(pid) is int and pid > 0, "Invalid process identity")
require(expected_start.isascii() and expected_start.isdecimal(), "Invalid process start identity")
proc = Path(f"/proc/{pid}")

if proc.exists():
    raw = (proc / "stat").read_text()
    fields = raw.rsplit(") ", 1)[1].split()
    state = fields[0]
    start = fields[19]
    require(start != expected_start or state in ("Z", "X"), "Original process remains active")

wrapper = runpy.run_path(
    "/var/ossec/active-response/bin/athenasec-endpoint.py",
    run_name="athenasec_evidence_inspection",
)
receipt_path = Path(wrapper["RECEIPT_FILE"])

receipt_stat = receipt_path.lstat()
require(stat.S_ISREG(receipt_stat.st_mode), "Receipt must be a regular file")
require(receipt_stat.st_uid == 0, "Invalid receipt owner")
require(stat.S_IMODE(receipt_stat.st_mode) == 0o600, "Invalid receipt permissions")

matches = []
for line in receipt_path.read_text().splitlines():
    item = json.loads(line)
    if item.get("action_id") == action_id:
        matches.append(item)

require(len(matches) == 1, "Missing or ambiguous endpoint receipt")

receipt = matches[0]
require(receipt["receiver_status"] == "ENDPOINT_VERIFIED", "Endpoint outcome was not verified")
require(receipt["execution_enabled"] is True, "Endpoint execution was disabled")

print(json.dumps({
    "action_id": action_id,
    "agent_id": "001",
    "pid": pid,
    "starttime": expected_start,
    "receipt": receipt,
}, sort_keys=True))
'''

    result = subprocess.run(
        [
            "docker", "exec", "-i", "-u", "0",
            CONTAINER, "python3", "-c", script, action_id,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )

    evidence = json.loads(result.stdout)
    if not isinstance(evidence, dict) or evidence.get("action_id") != action_id or evidence.get("agent_id") != "001":
        raise PermissionError("Unexpected endpoint evidence identity")
    receipt = evidence.get("receipt")
    if (
        not isinstance(receipt, dict)
        or receipt.get("action_id") != action_id
        or receipt.get("receiver_status") != "ENDPOINT_VERIFIED"
        or receipt.get("execution_enabled") is not True
    ):
        raise PermissionError("Unexpected endpoint evidence outcome")
    digest = hashlib.sha256(
        json.dumps(evidence, sort_keys=True).encode()
    ).hexdigest()

    return digest
