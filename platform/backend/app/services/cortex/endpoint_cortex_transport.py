"""Low-level Cortex transport for already policy-authorized endpoint envelopes.

This module deliberately DOES NOT issue signatures, authorize actions, or report
endpoint execution. Its acknowledgement means only that Wazuh dispatch was
accepted by Cortex's worker. Independent endpoint verification is mandatory.
"""
from __future__ import annotations

import re
import time
import os
from pathlib import Path
from collections.abc import Callable

import httpx


def _cortex_ca_verify(verify):
    """Resolve explicitly pinned Cortex CA with trust_env=False.

    httpx does not consult SSL_CERT_FILE when trust_env=False. The backend
    must explicitly provide its trusted certificate file to the client.
    Never weaken verify=True or substitute an unverified transport.
    """
    if verify is not True:
        return verify
    ca = os.environ.get("ATHENASEC_CORTEX_CA_FILE") or os.environ.get("SSL_CERT_FILE")
    if not ca:
        return True
    file = Path(ca)
    if not file.is_absolute() or file.is_symlink() or not file.is_file():
        raise PermissionError("Configured Cortex CA file is not a trusted regular file")
    return str(file)


ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")
AGENT_ID = re.compile(r"^[0-9]{3,8}$")
RESPONDERS = {
    "isolate_host": "AthenaSec_IsolateHost_1_0",
    "suspend_user_session": "AthenaSec_SuspendUserSession_1_0",
    "kill_process": "AthenaSec_KillProcess_1_0",
    "quarantine_file": "AthenaSec_QuarantineFile_1_0",
    "reset_password": "AthenaSec_ResetPassword_1_0",
}
TARGET_TYPES = {
    "isolate_host": "endpoint",
    "suspend_user_session": "account",
    "kill_process": "process",
    "quarantine_file": "file",
    "reset_password": "account",
}


class EndpointDispatchNotVerified(RuntimeError):
    """Cortex did not provide a matching, completed dispatch receipt."""


class EndpointCortexTransport:
    """Transport only. Caller must have obtained authorization from trusted backend."""

    def __init__(
        self, *, base_url: str, api_key: str,
        responder_ids: dict[str, str],
        client: httpx.Client | None = None,
        verify: bool = True,
        polls: int = 10,
        interval: float = 0.25,
        sleep: Callable[[float], None] = time.sleep,
        lab_wazuh_issuer=None,
    ):
        if not isinstance(base_url, str) or not base_url.startswith("https://"):
            raise ValueError("Cortex must use HTTPS")
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("Cortex API key is required")
        if set(responder_ids) != set(RESPONDERS) or any(
            not isinstance(v, str) or not v.strip() for v in responder_ids.values()
        ):
            raise ValueError("All five endpoint responder IDs must be pinned")
        if not isinstance(polls, int) or isinstance(polls, bool) or not 1 <= polls <= 120:
            raise ValueError("Invalid polling limit")
        self.base_url = base_url.rstrip("/")
        self.responder_ids = dict(responder_ids)
        self.client = client if client is not None else httpx.Client(
            timeout=15.0, verify=_cortex_ca_verify(verify), trust_env=False,
        )
        self.key = api_key
        self.polls = polls
        self.interval = interval
        self.sleep = sleep
        self.lab_wazuh_issuer = lab_wazuh_issuer

    def dispatch_pre_authorized(self, *, document: dict) -> dict:
        """Return DISPATCHED_UNVERIFIED, never an executed/completed receipt.

        The document MUST originate from issue_endpoint_authorization with
        persisted policy, exact approval, and target checks. Do not expose this
        method directly to an HTTP caller or AI agent.
        """
        if not isinstance(document, dict):
            raise PermissionError("Signed document required")
        auth = document.get("authorization")
        if not isinstance(auth, dict) or set(auth) != {
            "issued_at", "expires_at", "nonce", "signature"
        }:
            raise PermissionError("Exact signed authorization envelope required")
        if not isinstance(auth["signature"], str) or not re.fullmatch(
            r"[0-9a-f]{64}", auth["signature"]
        ):
            raise PermissionError("Malformed signature")
        if set(document) != {
            "version", "action_id", "action", "agent_id", "target_type",
            "target", "parameters", "authorization"
        } or document["version"] != 1:
            raise PermissionError("Unexpected action document fields")
        action = document["action"]
        action_id = document["action_id"]
        agent_id = document["agent_id"]
        if action not in RESPONDERS or not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
            raise PermissionError("Unsupported action or action ID")
        if not isinstance(agent_id, str) or not AGENT_ID.fullmatch(agent_id) or agent_id == "000":
            raise PermissionError("Invalid endpoint agent")
        if document["target_type"] != TARGET_TYPES[action] or not isinstance(document["target"], str):
            raise PermissionError("Invalid action target type")
        if not isinstance(document["parameters"], dict):
            raise PermissionError("Invalid parameters")
        # Cortex worker expects the nested job contract and exact signed document.
        job = {
            "dataType": "other",
            "config": {"action": action},
            "data": {
                "agent_id": agent_id,
                "target_type": document["target_type"],
                "target": document["target"],
                "parameters": document["parameters"],
            },
        }
        request = {
            "dataType": "other",
            "data": {
                "job": job,
                "action_id": action_id,
                "signed_document": document,
            },
            "tlp": 0,
            "pap": 0,
            "message": "AthenaSec authorized endpoint dispatch",
        }
        # JWT is minted only AFTER all authorization and target checks, for
        # this one Cortex job; never return it in audit or dispatch receipts.
        # This is lab-only. Cortex job inputs are accessible to Cortex admins.
        if self.lab_wazuh_issuer is not None:
            if (os.getenv("ATHENASEC_ENDPOINT_EPHEMERAL_WAZUH_ENABLED") != "true"
                    or os.getenv("ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED") != "true"
                    or os.getenv("ATHENASEC_ENDPOINT_DISPATCH_ENABLED") != "true"
                    or os.getenv("AUTONOMOUS_RESPONSE_ENABLED") != "true"):
                raise PermissionError("Lab-only Wazuh JWT dispatch is disabled")
            request["data"]["relay_credentials"] = self.lab_wazuh_issuer.issue()
        endpoint = self.responder_ids[action]
        headers = {"Authorization": f"Bearer {self.key}"}
        response = self.client.post(
            f"{self.base_url}/api/responder/{endpoint}/run",
            headers=headers, json=request,
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise EndpointDispatchNotVerified("Invalid Cortex submission")
        job_id = payload.get("id") or payload.get("_id")
        if not isinstance(job_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", job_id):
            raise EndpointDispatchNotVerified("Missing Cortex job ID")
        status = None
        for _ in range(self.polls):
            r = self.client.get(f"{self.base_url}/api/job/{job_id}", headers=headers)
            r.raise_for_status()
            state = r.json()
            if not isinstance(state, dict):
                raise EndpointDispatchNotVerified("Invalid job status")
            status = state.get("status")
            if status in ("Success", "Failure"):
                break
            self.sleep(self.interval)
        if status != "Success":
            raise EndpointDispatchNotVerified("Cortex job not successful")
        r = self.client.get(f"{self.base_url}/api/job/{job_id}/report", headers=headers)
        r.raise_for_status()
        outer = r.json()
        if not isinstance(outer, dict):
            raise EndpointDispatchNotVerified("Invalid job report")
        report = outer.get("report", outer)
        if not isinstance(report, dict):
            raise EndpointDispatchNotVerified("Invalid worker report")
        full = report.get("full")
        if (
            report.get("success") is not True
            or not isinstance(full, dict)
            or full.get("status") != "DISPATCHED_UNVERIFIED"
            or full.get("agent_id") != agent_id
            or full.get("action_id") != action_id
            or report.get("operations") != []
        ):
            raise EndpointDispatchNotVerified("Worker dispatch receipt missing or mismatched")
        return {
            "status": "DISPATCHED_UNVERIFIED",
            "action_id": action_id,
            "agent_id": agent_id,
            "cortex_job_id": job_id,
        }
