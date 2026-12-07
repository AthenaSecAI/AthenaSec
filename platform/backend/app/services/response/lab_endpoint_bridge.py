"""Trusted-backend-only, explicit lab endpoint dispatch integration.

Never treats a Cortex dispatch receipt as proof of endpoint execution.
This deliberately supports only a guarded lab kill_process action.
"""
from __future__ import annotations
import json
import os
from pathlib import Path

from app.services.cortex.endpoint_authorized_dispatch import AuthorizedEndpointDispatch
from app.services.cortex.endpoint_cortex_transport import EndpointCortexTransport, RESPONDERS
from app.services.cortex.endpoint_postgres_journal import PostgresEndpointDispatchJournal

LAB_ACTIONS = frozenset({"kill_process", "quarantine_file"})


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise PermissionError(f"Missing required {name}")
    return value


def dispatch_lab_endpoint_action(*, store, action, decision, approval_id,
                                 response_mode, operator_execution_enabled,
                                 protection_registry):
    """Return a pending receipt or fail closed; never return verified."""
    if action.action_type not in LAB_ACTIONS:
        raise PermissionError("No verified lab endpoint executor for action")
    if (os.getenv("AUTONOMOUS_RESPONSE_ENABLED") != "true"
            or os.getenv("ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED") != "true"
            or os.getenv("ATHENASEC_ENDPOINT_DISPATCH_ENABLED") != "true"
            or not operator_execution_enabled
            or response_mode not in ("SUPERVISED", "AUTONOMOUS")):
        raise PermissionError("Lab response execution disabled")
    if protection_registry is None or not callable(getattr(protection_registry, "inspect", None)):
        raise PermissionError("Trusted target protection unavailable")
    if decision.outcome not in ("AUTO_ALLOWED", "APPROVAL_REQUIRED"):
        raise PermissionError("Policy does not authorize action")
    if decision.outcome == "APPROVAL_REQUIRED" and not approval_id:
        raise PermissionError("Exact-action human approval required")

    agent_id = _required_env("ATHENASEC_ENDPOINT_LAB_AGENT_ID")
    if agent_id != "001":
        raise PermissionError("This lab transport is pinned to agent 001")

    responder_ids = json.loads(_required_env("ATHENASEC_ENDPOINT_RESPONDER_IDS_JSON"))
    if not isinstance(responder_ids, dict) or set(responder_ids) != set(RESPONDERS):
        raise PermissionError("All responder identities must be pinned")
    if any(not isinstance(value, str) or not value.strip() for value in responder_ids.values()):
        raise PermissionError("Invalid responder identity")

    journal_file = Path(_required_env("ATHENASEC_ENDPOINT_DISPATCH_JOURNAL"))
    if not journal_file.is_absolute() or journal_file.is_symlink():
        raise PermissionError("Untrusted journal path")
    key_file = _required_env("ATHENASEC_ENDPOINT_SIGNING_KEY_FILE")
    url = _required_env("CORTEX_URL")
    api_key = _required_env("CORTEX_API_KEY")
    if not url.startswith("https://"):
        raise PermissionError("Cortex requires HTTPS")

    def target_protection_check(*, target_type, target):
        observation = protection_registry.inspect(target_type=target_type, target=target)
        return bool(observation.protected_target or observation.allowlisted_target)

    issuer = None
    if os.getenv("ATHENASEC_ENDPOINT_EPHEMERAL_WAZUH_ENABLED") == "true":
        from app.services.response.lab_wazuh_ephemeral import LabWazuhCredentialIssuer
        issuer = LabWazuhCredentialIssuer.from_environment()
    transport = EndpointCortexTransport(
        base_url=url, api_key=api_key, responder_ids=responder_ids,
        verify=True, lab_wazuh_issuer=issuer,
    )
    dispatch = AuthorizedEndpointDispatch(
        transport=transport,
        journal=PostgresEndpointDispatchJournal(_required_env("ATHENASEC_DATABASE_URL")),
        key_file=key_file,
    )
    return dispatch.submit(
        store=store,
        proposed_action_id=action.proposed_action_id,
        policy_decision_id=decision.decision_id,
        agent_id=agent_id,
        approval_id=approval_id,
        response_mode=response_mode,
        execution_enabled=operator_execution_enabled,
        target_protection_check=target_protection_check,
    )
