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

from app.services.cortex.cortex_client import check_cortex_job_identity
from app.services.cortex.enrolled_operation_catalogue import ROLE_BY_OPERATION, ROLE_OPERATIONS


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
        enrolled_action_roles: dict[str, str] | None = None,
        relay_url=None,
        relay_ca=None,
        reserve_relay=None,
    ):
        if not isinstance(base_url, str):
            raise ValueError("Cortex must use HTTPS")
        url = httpx.URL(base_url)
        if (url.scheme != "https" or not url.host or url.userinfo or url.query or url.fragment
                or verify is False):
            raise ValueError("Cortex must use verified HTTPS")
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("Cortex API key is required")
        if (responder_ids or not enrolled_action_roles) and (set(responder_ids) != set(RESPONDERS) or any(
            not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", v) for v in responder_ids.values()
        ) or len(set(responder_ids.values())) != len(RESPONDERS)):
            raise ValueError("All five endpoint responder IDs must be distinct and pinned")
        if not isinstance(polls, int) or isinstance(polls, bool) or not 1 <= polls <= 120:
            raise ValueError("Invalid polling limit")
        self.base_url = base_url.rstrip("/")
        self.responder_ids = dict(responder_ids)
        self.relay_url, self.relay_ca, self.reserve_relay = relay_url, relay_ca, reserve_relay
        self.enrolled_action_roles = dict(enrolled_action_roles or {})
        configured = list(self.enrolled_action_roles.values())
        if (not self.enrolled_action_roles.keys() <= ROLE_OPERATIONS.keys()
                or any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)
                       for value in configured)
                or len(set(configured)) != len(configured)
                or set(configured).intersection(responder_ids.values())):
            raise ValueError("Each enrolled endpoint responder role must be distinctly pinned")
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
        return self._dispatch_request(
            self.responder_ids[action], request, expected={"agent_id": agent_id, "action_id": action_id},
        )

    def dispatch_enrolled_operation(self, *, document: dict):
        """Submit a signed endpoint grant from trusted backend orchestration."""
        base = {"version", "action_id", "agent_id", "asset_id", "investigation_id", "operation", "target", "authorization"}
        if (not isinstance(document, dict) or set(document) not in
                (base, base | {"policy_version", "decision_id", "approval_id"})
                or type(document["version"]) is not int or document["version"] != 2):
            raise PermissionError("Exact signed enrolled endpoint grant required")
        operation = document["operation"]
        endpoint = self.enrolled_action_roles.get(ROLE_BY_OPERATION.get(operation))
        if (not endpoint or not ACTION_ID.fullmatch(document["action_id"])
                or not AGENT_ID.fullmatch(document["agent_id"]) or not self.relay_url or not callable(self.reserve_relay)):
            raise PermissionError("Unrecognized enrolled operation or relay identity")
        self.reserve_relay(document)
        request = {
             "dataType": "other", "data": {"signed_document": document, "relay_url": self.relay_url,
                                         "relay_ca": self.relay_ca}, "tlp": 0, "pap": 0,
            "message": "AthenaSec authorized enrolled endpoint operation",
        }
        expected = {key: document[key] for key in ("action_id", "agent_id", "asset_id", "operation")}
        return self._dispatch_request(endpoint, request, expected=expected)

    def _dispatch_request(self, endpoint, request, *, expected):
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
        def check_identity(job, *, terminal=False):
            try:
                check_cortex_job_identity(job, job_id, endpoint, terminal=terminal)
            except RuntimeError as exc:
                raise EndpointDispatchNotVerified("Cortex job or responder identity mismatch") from exc

        check_identity(payload)
        status = None
        for _ in range(self.polls):
            r = self.client.get(f"{self.base_url}/api/job/{job_id}", headers=headers)
            r.raise_for_status()
            state = r.json()
            if not isinstance(state, dict):
                raise EndpointDispatchNotVerified("Invalid job status")
            check_identity(state)
            status = state.get("status")
            if status in ("Success", "Failure"):
                break
            self.sleep(self.interval)
        if status == "Failure":
            failed = self.client.get(f"{self.base_url}/api/job/{job_id}/report", headers=headers)
            failed.raise_for_status()
            failed_job = failed.json()
            if not isinstance(failed_job, dict):
                raise EndpointDispatchNotVerified(f"Cortex job {job_id} returned an invalid failure report")
            check_identity(failed_job, terminal=True)
            if failed_job.get("status") != "Failure":
                raise EndpointDispatchNotVerified(f"Cortex job {job_id} returned an inconsistent failure status")
            report = failed_job.get("report")
            code = report.get("errorMessage") if isinstance(report, dict) else None
            safe_codes = {
                "ATHENA_ROLE_PIN_MISSING_OR_UNKNOWN", "ATHENA_SIGNED_OPERATION_ROLE_MISMATCH",
                "ATHENA_MANAGER_ISOLATION_PROHIBITED", "ATHENA_AUTHORIZATION_INVALID_OR_STALE",
                "ATHENA_RELAY_DESTINATION_INVALID", "ATHENA_RELAY_CA_INVALID", "ATHENA_RELAY_ACK_INVALID",
                "ATHENA_RELAY_TRANSPORT_ERROR", "ATHENA_WORKER_INPUT_OR_OUTPUT_INVALID",
            }
            if (not isinstance(code, str) or
                    (code not in safe_codes and not re.fullmatch(r"ATHENA_RELAY_HTTP_[45][0-9]{2}", code))):
                code = "no recognized worker diagnostic"
            raise EndpointDispatchNotVerified(f"Cortex job {job_id} failed ({code})")
        if status != "Success":
            raise EndpointDispatchNotVerified(f"Cortex job {job_id} did not reach a successful terminal state before timeout")
        r = self.client.get(f"{self.base_url}/api/job/{job_id}/report", headers=headers)
        r.raise_for_status()
        outer = r.json()
        if not isinstance(outer, dict):
            raise EndpointDispatchNotVerified("Invalid job report")
        check_identity(outer, terminal=True)
        if outer.get("status") != "Success":
            raise EndpointDispatchNotVerified("Cortex job report is not successful")
        report = outer.get("report")
        if not isinstance(report, dict):
            raise EndpointDispatchNotVerified("Invalid worker report")
        full = report.get("full")
        if (
            report.get("success") is not True
            or not isinstance(full, dict)
            or full.get("status") != "DISPATCHED_UNVERIFIED"
            or any(full.get(key) != value for key, value in expected.items())
            or report.get("operations") != []
        ):
            raise EndpointDispatchNotVerified(f"Cortex job {job_id} returned an invalid or mismatched dispatch acknowledgement")
        return {
            "status": "DISPATCHED_UNVERIFIED",
            **expected,
            "cortex_job_id": job_id,
        }
