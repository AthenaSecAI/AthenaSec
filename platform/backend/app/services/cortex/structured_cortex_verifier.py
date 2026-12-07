from app.services.cortex.enforcement_binding import canonical_containment, client_for_proposal
from typing import Protocol

from app.schemas import (
    ActionExecutionResultRecord,
    ProposedActionRecord,
)
from app.services.execution.action_verification import (
    StructuredVerificationObservation,
)


class CortexVerificationClient(
    Protocol
):
    responder_id: str

    def run_responder(
        self,
        action: str,
        target: str,
    ) -> dict:
        ...


def _same_ip(expected: str, reported: object) -> bool:
    kind = "network" if "/" in expected else "ip"
    if not isinstance(reported, str):
        return False
    try:
        return canonical_containment(expected, kind) == canonical_containment(reported, kind)
    except ValueError:
        return False


def _job_identity(payload):
    return {
        name: payload[name]
        for name in ("cortex_job_id", "cortex_job_status")
        if isinstance(payload.get(name), str)
    }


class CortexBlockIpStateVerifier:
    def __init__(
        self,
        *,
        client: CortexVerificationClient,
        enrolled_clients=None,
    ):
        self.client = client
        self.enrolled_clients = enrolled_clients or {}

    def verify(
        self,
        proposed_action: (
            ProposedActionRecord
        ),
        action_result: (
            ActionExecutionResultRecord
        ),
    ) -> (
        StructuredVerificationObservation
    ):
        if (
            proposed_action.action_type
            != "block_ip"
        ):
            raise ValueError(
                "Cortex block verifier "
                "only supports block_ip."
            )

        canonical_containment(proposed_action.target, proposed_action.target_type)
        client = client_for_proposal(proposed_action, self.client, self.enrolled_clients)

        payload = (
            client.run_responder(
                action="verify_block_ip",
                target=(
                    proposed_action.target
                ),
            )
        )

        if not isinstance(payload, dict) or payload.get("success") is not True:
            raise RuntimeError("Cortex block verification responder reported failure.")

        full = payload.get(
            "full"
        )

        if not isinstance(
            full,
            dict,
        ):
            raise RuntimeError(
                "Cortex verification "
                "response is missing "
                "structured full data."
            )

        reported_target = (
            full.get(
                "target"
            )
        )

        if not _same_ip(proposed_action.target, reported_target):
            raise RuntimeError(
                "Cortex verification "
                "target does not match "
                "the authorized target."
            )

        identity = getattr(client, "enforcement_id", None)
        if identity and (full.get("enforcement_id") != identity or full.get("operation") != "verify_block_ip"):
            raise RuntimeError("Independent Cortex verifier reported a different enforcement binding.")
        blocked = full.get(
            "blocked"
        )

        if not isinstance(
            blocked,
            bool,
        ):
            raise RuntimeError(
                "Cortex verification "
                "response must contain "
                "a boolean blocked state."
            )

        if blocked:
            status = "SUCCESS"

            message = (
                "The authorized IP was independently observed "
                "in the managed firewall set."
            )

        else:
            status = "FAILED"

            message = (
                "The authorized IP block "
                "was not present during "
                "post-action verification."
            )

        return (
            StructuredVerificationObservation(
                status=status,
                message=message,
                details={
                    "target": (
                        proposed_action.target
                    ),
                    "blocked": blocked,
                    **({"enforcement_id": identity} if identity else {}),
                    "responder_id": (
                        client.responder_id
                    ),
                    **_job_identity(payload),
                    "action_result_id": (
                        action_result
                        .action_result_id
                    ),
                    "verification_source": (
                        "cortex_read_only_responder"
                    ),
                },
            )
        )

    def verify_unblocked(
        self,
        target: str,
    ) -> StructuredVerificationObservation:
        return self._verify_unblocked(target, "ip", self.client)

    def verify_restored(self, proposed_action):
        client = client_for_proposal(proposed_action, self.client, self.enrolled_clients)
        return self._verify_unblocked(proposed_action.target, proposed_action.target_type, client)

    def _verify_unblocked(self, target, target_type, client):
        try:
            canonical_containment(target, target_type)
        except ValueError as exc:
            raise ValueError("Unblock verification requires a valid IP address or enrolled CIDR.") from exc
        payload = client.run_responder(
            action="verify_block_ip",
            target=target,
        )

        if (
            not isinstance(payload, dict)
            or payload.get("success") is not True
        ):
            raise RuntimeError(
                "Cortex unblock verification "
                "responder reported failure."
            )

        full = payload.get("full")

        if not isinstance(full, dict):
            raise RuntimeError(
                "Cortex unblock verification "
                "is missing structured full data."
            )

        if not _same_ip(target, full.get("target")):
            raise RuntimeError(
                "Cortex unblock verification "
                "target does not match."
            )

        identity = getattr(client, "enforcement_id", None)
        if identity and (full.get("enforcement_id") != identity or full.get("operation") != "verify_block_ip"):
            raise RuntimeError("Independent Cortex verifier reported a different enforcement binding.")
        blocked = full.get("blocked")

        if not isinstance(blocked, bool):
            raise RuntimeError(
                "Cortex unblock verification "
                "requires a boolean blocked state."
            )

        return StructuredVerificationObservation(
            status="FAILED" if blocked else "SUCCESS",
            message=(
                "The containment target is still present in its managed set." if blocked
                else "The containment target is confirmed absent from its managed set."
            ),
            details={
                "target": target,
                "blocked": blocked,
                **({"enforcement_id": identity} if identity else {}),
                "responder_id": client.responder_id,
                "verification_source": "cortex_read_only_responder",
                **_job_identity(payload),
            },
        )
