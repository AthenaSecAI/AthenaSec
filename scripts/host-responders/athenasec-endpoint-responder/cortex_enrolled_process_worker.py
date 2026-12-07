#!/usr/bin/env python3
"""Enrolled Cortex worker. Dispatch to a verified relay without carrying credentials."""

import json
import re
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from enrolled_operation_catalogue import ROLE_OPERATIONS


class WorkerRejection(PermissionError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def validate_job(job, *, now=None):
    if not isinstance(job, dict) or job.get("dataType") != "other":
        raise ValueError("Expected a structured Cortex endpoint job")
    config = job.get("config")
    role = config.get("service") if isinstance(config, dict) else None
    roles = ROLE_OPERATIONS.get(role) if isinstance(role, str) else None
    if roles is None:
        raise WorkerRejection("ATHENA_ROLE_PIN_MISSING_OR_UNKNOWN")
    data = job["data"]
    document = data["signed_document"]
    base = {"version", "action_id", "agent_id", "asset_id", "investigation_id", "operation", "target", "authorization"}
    if (set(data) != {"signed_document", "relay_url", "relay_ca"}
            or set(document) not in (base, base | {"policy_version", "decision_id", "approval_id"})
            or type(document["version"]) is not int or document["version"] != 2
            or document["operation"] not in roles
            or not re.fullmatch(r"PACT-[A-Za-z0-9-]{1,100}", document["action_id"])
            or not re.fullmatch(r"[0-9]{3,8}", document["agent_id"])):
        raise WorkerRejection("ATHENA_SIGNED_OPERATION_ROLE_MISMATCH")
    if document["agent_id"] == "000" and document["operation"] in {"isolate_host", "restore_host",
                                                                  "verify_isolated_host", "verify_restored_host"}:
        raise WorkerRejection("ATHENA_MANAGER_ISOLATION_PROHIBITED")
    auth = document["authorization"]
    current = int(time.time()) if now is None else now
    if (set(auth) != {"issued_at", "expires_at", "nonce", "signature"}
            or type(auth["issued_at"]) is not int or type(auth["expires_at"]) is not int
            or not auth["issued_at"] <= current < auth["expires_at"] <= auth["issued_at"] + 60
            or not re.fullmatch(r"[a-f0-9]{32}", auth["nonce"])
            or not re.fullmatch(r"[a-f0-9]{64}", auth["signature"])):
        raise WorkerRejection("ATHENA_AUTHORIZATION_INVALID_OR_STALE")
    url = urlsplit(data["relay_url"])
    if (url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment
            or url.path != "/api/v1/enforcement/relay"):
        raise WorkerRejection("ATHENA_RELAY_DESTINATION_INVALID")
    ca = data["relay_ca"]
    if not isinstance(ca, str) or len(ca) > 16384 or not ca.startswith("-----BEGIN CERTIFICATE-----"):
        raise WorkerRejection("ATHENA_RELAY_CA_INVALID")
    return document


def relay(job, *, client_factory=httpx.Client):
    grant = validate_job(job)
    data = job["data"]
    try:
        context = ssl.create_default_context(cadata=data["relay_ca"])
    except (ssl.SSLError, ValueError) as error:
        raise WorkerRejection("ATHENA_RELAY_CA_INVALID") from error
    with client_factory(verify=context, trust_env=False, follow_redirects=False, timeout=50) as client:
        try:
            result = client.post(data["relay_url"], json=grant)
            result.raise_for_status()
        except httpx.HTTPStatusError as error:
            raise WorkerRejection(f"ATHENA_RELAY_HTTP_{error.response.status_code}") from error
        except httpx.TransportError as error:
            raise WorkerRejection("ATHENA_RELAY_TRANSPORT_ERROR") from error
        try:
            acknowledgement = result.json()
        except ValueError as error:
            raise WorkerRejection("ATHENA_RELAY_ACK_INVALID") from error
        if acknowledgement != {"accepted": True}:
            raise WorkerRejection("ATHENA_RELAY_ACK_INVALID")
    return {"success": True, "operations": [], "full": {
        **{name: grant[name] for name in ("operation", "action_id", "agent_id", "asset_id")},
        "status": "DISPATCHED_UNVERIFIED",
    }}


def main():
    if len(sys.argv) != 2:
        return 2
    root = Path(sys.argv[1])
    try:
        with (root / "input" / "input.json").open("rb") as stream:
            data = stream.read(65537)
        if len(data) > 65536:
            raise ValueError("Oversized Cortex job")
        report = relay(json.loads(data))
    except Exception as exc:
        code = exc.code if isinstance(exc, WorkerRejection) else "ATHENA_WORKER_INPUT_OR_OUTPUT_INVALID"
        report = {"success": False, "errorMessage": code, "operations": []}
    target = root / "output" / "output.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, separators=(",", ":")))
    return 0 if report["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
