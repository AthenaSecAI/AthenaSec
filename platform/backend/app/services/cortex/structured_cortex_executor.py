from app.services.cortex.enforcement_binding import (
    action_binding_pin, canonical_containment, client_for_proposal, RANGE_DURATION_LIMIT,
)

from app.services.cortex.cortex_client import HttpCortexClient
from typing import Protocol

from app.schemas import (
    ProposedActionRecord,
)
from app.services.execution.structured_execution import (
    StructuredExecutorResult,
)


class CortexBlockIpClient(
    Protocol
):
    responder_id: str

    def run_responder(
        self,
        action: str,
        target: str,
    ) -> dict:
        ...


class CortexStructuredActionExecutor:
    def __init__(
        self,
        *,
        client: CortexBlockIpClient,
        enrolled_clients=None,
    ):
        self.client = client
        self.enrolled_clients = enrolled_clients or {}

    def _validate_block_ip(
        self,
        proposed_action: (
            ProposedActionRecord
        ),
    ) -> int:
        if proposed_action.target_type not in {"ip", "network"}:
            raise ValueError("block_ip requires target_type=ip or target_type=network.")
        try:
            canonical_containment(proposed_action.target, proposed_action.target_type)
        except ValueError as exc:
            raise ValueError("block_ip requires a valid IP address or canonical enrolled CIDR.") from exc
        client_for_proposal(proposed_action, self.client, self.enrolled_clients)

        parameters = (
            proposed_action.parameters
        )

        keys = {"duration_minutes"}
        if action_binding_pin(proposed_action):
            keys.add("enforcement_binding")
        if set(parameters) != keys:
            raise ValueError("block_ip parameters must contain duration_minutes and a valid binding if enrolled.")

        duration_minutes = (
            parameters[
                "duration_minutes"
            ]
        )

        if (
            isinstance(
                duration_minutes,
                bool,
            )
            or not isinstance(
                duration_minutes,
                int,
            )
            or duration_minutes < 1
            or duration_minutes > (RANGE_DURATION_LIMIT if proposed_action.target_type == "network" else 1440)
        ):
            raise ValueError(
                "block_ip parameters "
                "contain an invalid "
                "duration_minutes value."
            )

        if (
            not proposed_action.reversible
            or (
                proposed_action
                .rollback_action_type
                != "unblock_ip"
            )
            or (
                proposed_action
                .rollback_parameters
                != {}
            )
        ):
            raise ValueError(
                "block_ip rollback "
                "contract is invalid."
            )

        return duration_minutes

    def execute(
        self,
        proposed_action: (
            ProposedActionRecord
        ),
        *,
        on_job=None,
    ) -> StructuredExecutorResult:
        if (
            proposed_action.action_type
            != "block_ip"
        ):
            raise ValueError(
                "Cortex responder for "
                f"{proposed_action.action_type} "
                "is not configured."
            )

        duration_minutes = (
            self._validate_block_ip(
                proposed_action
            )
        )

        client = client_for_proposal(proposed_action, self.client, self.enrolled_clients)
        if on_job is not None and isinstance(client, HttpCortexClient):
            cortex_result = client.run_responder(
                action="block_ip", target=proposed_action.target, on_job=on_job,
                action_id=proposed_action.proposed_action_id, duration_minutes=duration_minutes,
            )
        else:
            cortex_result = client.run_responder(action="block_ip", target=proposed_action.target)
        return self._receipt(proposed_action, duration_minutes, cortex_result, client)

    def recover_receipt(self, proposed_action, responder_id, job_id):
        client = client_for_proposal(proposed_action, self.client, self.enrolled_clients)
        if not isinstance(client, HttpCortexClient) or client.responder_id != responder_id:
            raise RuntimeError("The recorded Cortex job does not belong to the configured block responder.")
        duration = self._validate_block_ip(proposed_action)
        report = client.read_job_report(job_id, proposed_action.target, action="block_ip")
        return self._receipt(proposed_action, duration, report, client) if report is not None else None

    def _receipt(self, proposed_action, duration_minutes, cortex_result, client):
        message = (
            cortex_result.get(
                "full",
                {},
            ).get(
                "message"
            )
        )

        if (
            not isinstance(
                message,
                str,
            )
            or not message.strip()
        ):
            message = (
                "Cortex completed "
                "block_ip for "
                f"{proposed_action.target}."
            )

        return StructuredExecutorResult(
            message=message,
            details={
                "action_type": (
                    proposed_action
                    .action_type
                ),
                "target_type": (
                    proposed_action
                    .target_type
                ),
                "target": (
                    proposed_action
                    .target
                ),
                "parameters": {
                    "duration_minutes": (
                        duration_minutes
                    ),
                },
                "responder_id": client.responder_id,
                **{
                    field: value for field in ("enforcement_id", "enforcement_kind", "monitored_asset")
                    if (value := getattr(client, field, None)) is not None
                },
                "cortex_result": (
                    cortex_result
                ),
            },
        )

class CortexStructuredRollbackExecutor:
    def __init__(
        self,
        *,
        client: CortexBlockIpClient,
        enrolled_clients=None,
    ):
        self.client = client
        self.enrolled_clients = enrolled_clients or {}

    def rollback(
        self,
        proposed_action: ProposedActionRecord,
        *,
        on_job=None,
    ) -> StructuredExecutorResult:
        if (
            proposed_action.action_type
            != "block_ip"
            or not proposed_action.reversible
            or proposed_action
            .rollback_action_type
            != "unblock_ip"
            or proposed_action
            .rollback_parameters
            != {}
        ):
            raise ValueError(
                "block_ip rollback "
                "contract is invalid."
            )

        canonical_containment(proposed_action.target, proposed_action.target_type)
        client = client_for_proposal(proposed_action, self.client, self.enrolled_clients)

        if on_job is not None and isinstance(client, HttpCortexClient):
            cortex_result = client.run_responder(
                action="unblock_ip", target=proposed_action.target, on_job=on_job,
                action_id=proposed_action.proposed_action_id,
            )
        else:
            cortex_result = client.run_responder(action="unblock_ip", target=proposed_action.target)
        return self._receipt(proposed_action, cortex_result, client)

    def recover_receipt(self, proposed_action, responder_id, job_id):
        client = client_for_proposal(proposed_action, self.client, self.enrolled_clients)
        if not isinstance(client, HttpCortexClient) or client.responder_id != responder_id:
            raise RuntimeError("The recorded Cortex job does not belong to the configured unblock responder.")
        report = client.read_job_report(job_id, proposed_action.target, action="unblock_ip")
        return self._receipt(proposed_action, report, client) if report is not None else None

    def _receipt(self, proposed_action, cortex_result, client):
        message = (
            cortex_result.get(
                "full",
                {},
            ).get(
                "message"
            )
        )

        if (
            not isinstance(
                message,
                str,
            )
            or not message.strip()
        ):
            message = (
                "Cortex completed "
                "unblock_ip for "
                f"{proposed_action.target}."
            )

        return StructuredExecutorResult(
            message=message,
            details={
                "action_type": (
                    "unblock_ip"
                ),
                "target": (
                    proposed_action.target
                ),
                "responder_id": client.responder_id,
                **{
                    field: value for field in ("enforcement_id", "enforcement_kind", "monitored_asset")
                    if (value := getattr(client, field, None)) is not None
                },
                "cortex_result": (
                    cortex_result
                ),
            },
        )
