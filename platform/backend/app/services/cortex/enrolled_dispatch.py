"""Route production endpoint operations through the existing durable Cortex dispatch journal."""

from app.services.cortex.endpoint_authorized_dispatch import PendingEndpointVerification
from app.services.cortex.enrolled_operation_catalogue import ROLE_BY_OPERATION

PRIMARY_MUTATIONS = {
    "isolate_host", "lock_account", "reset_password", "suspend_user_session", "kill_process", "quarantine_file",
}


class EnrolledEndpointDispatch:
    def __init__(self, *, transport, journal, configuration):
        self.transport = transport
        self.journal = journal
        self.configuration = configuration

    def route(self, document, *, origin):
        if not isinstance(document, dict) or document.get("version") != 2:
            raise PermissionError("An enrolled endpoint authorization is required")
        operation = document.get("operation")
        role = ROLE_BY_OPERATION.get(operation)
        asset = self.configuration.endpoints.get(document.get("agent_id"))
        if (asset is None or role not in asset.roles or role not in self.configuration.responders
                or asset.asset_id != document.get("asset_id") or origin.source != "wazuh"
                or not asset.matches(origin.metadata)):
            raise PermissionError("The operation does not match a verified enrolled responder route")
        return asset

    def submit(self, *, document, action, decision, approval_id, origin):
        """Reserve once before dispatch. The return value describes unverified submission only."""
        asset = self.route(document, origin=origin)
        action_id = action.proposed_action_id
        if (document.get("operation") not in PRIMARY_MUTATIONS or document["operation"] != action.action_type
                or document.get("action_id") != action_id or action.incident_id != origin.incident_id
                or document.get("investigation_id") != action.investigation_id
                or decision.proposed_action_id != action_id or decision.incident_id != action.incident_id
                or decision.outcome != "APPROVAL_REQUIRED" or not approval_id):
            raise PermissionError("Endpoint dispatch approval does not match the enrolled action")
        if self.journal.reserve(action_id=action_id, agent_id=asset.agent_id,
                                policy_decision_id=decision.decision_id, approval_id=approval_id,
                                **({"manager_local": True} if asset.manager_local else {})) is not True:
            raise PermissionError("Endpoint action was already reserved")
        try:
            receipt = self.transport.dispatch_enrolled_operation(document=document)
            if (receipt.get("status") != "DISPATCHED_UNVERIFIED" or receipt.get("action_id") != action_id
                    or receipt.get("operation") != action.action_type or receipt.get("agent_id") != asset.agent_id
                    or receipt.get("asset_id") != asset.asset_id or not receipt.get("cortex_job_id")):
                raise RuntimeError("The remote dispatch receipt cannot be authenticated")
        except Exception:
            self.journal.record(action_id=action_id, status="DISPATCH_UNKNOWN_REQUIRES_RECONCILIATION")
            raise
        job = receipt["cortex_job_id"]
        self.journal.record(action_id=action_id, status="DISPATCHED_UNVERIFIED", cortex_job_id=job)
        return PendingEndpointVerification(action_id=action_id, agent_id=asset.agent_id, cortex_job_id=job)

    def dispatch_observation(self, *, document, origin):
        self.route(document, origin=origin)
        operation = document["operation"]
        if operation not in {"get_asset_context", "get_logs", "capture_telemetry"} and not operation.startswith(
            ("observe_", "verify_")
        ):
            raise PermissionError("The observation dispatch role is read-only")
        return self.transport.dispatch_enrolled_operation(document=document)
