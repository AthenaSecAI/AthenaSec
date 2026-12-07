"""Record operator-confirmed removal of a specific previously failed expiry."""

import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path

import psycopg
from dotenv import dotenv_values

from app.schemas import IncidentAuditRecord
from app.services.audit.audit_store import PostgresAuditStore
from app.services.containment.containment_expiry_store import PostgresContainmentExpiryStore
from app.services.containment.containment_expiry_worker import _identity, _validate_original_containment
from app.services.execution.action_rollback import _rollback_id
from app.services.execution.target_operation_coordinator import PostgresTargetOperationCoordinator
from app.services.storage.incident_response_store.postgres import PostgresIncidentResponseStore


def record_observed_expiry(dsn, expiry_id, *, observer, now=None):
    """Finalize a failed local IPv4 expiry from a confirmed absence and bound rollback receipt."""
    if os.environ.get("ATHENASEC_POSTGRES_SCHEMA_BOOTSTRAP") != "false":
        raise ValueError("Operator reconciliation requires schema bootstrap to be disabled.")
    if not observer.strip():
        raise ValueError("An observer is required.")
    now = now or datetime.now(timezone.utc)
    initial = PostgresContainmentExpiryStore(dsn).get_expiry(expiry_id)
    if initial is None:
        raise ValueError("Expiry obligation not found.")
    ipaddress.IPv4Address(initial.target)

    coordinator = PostgresTargetOperationCoordinator(dsn)
    with coordinator.try_hold(initial.target) as acquired:
        if not acquired:
            raise RuntimeError("A response operation is active for this target.")
        with psycopg.connect(dsn, connect_timeout=5, options="-c statement_timeout=5000") as connection:
            def shared_connection(*_args, **_kwargs):
                return nullcontext(connection)

            expiry_store = PostgresContainmentExpiryStore(dsn, connect=shared_connection)
            audit_store = PostgresAuditStore(dsn, connect=shared_connection)
            response_store = PostgresIncidentResponseStore(dsn, connect=shared_connection)
            expiry = expiry_store.get_expiry(expiry_id)
            if expiry is None or expiry.target != initial.target:
                raise ValueError("Expiry identity changed during reconciliation.")
            audit_id = _identity("IAUDIT-", f"athenasec:observed-expiry:{expiry.expiry_id}")
            if expiry.status == "COMPLETED" and audit_store.get_incident_event(audit_id) is not None:
                return "already_reconciled"
            if expiry.status != "FAILED":
                raise ValueError("Only a failed expiry can be reconciled.")
            if expiry_store.has_other_unresolved_containment(expiry_id=expiry_id, target=expiry.target):
                raise ValueError("Another unresolved containment exists for this target.")

            action, response, verification = _validate_original_containment(expiry=expiry, store=response_store)
            rollback = response_store.get_action_rollback(_rollback_id(
                response_action_id=response.response_action_id,
                verification_id=verification.verification_id, rollback_action_type="unblock_ip",
            ))
            if (
                rollback is None or rollback.status != "completed" or rollback.target != expiry.target
                or rollback.response_action_id != response.response_action_id
                or rollback.proposed_action_id != action.proposed_action_id
                or rollback.verification_id != verification.verification_id
                or rollback.rollback_action_type != "unblock_ip"
            ):
                raise ValueError("No matching completed rollback receipt exists.")
            cortex_result = rollback.details.get("cortex_result")
            if not isinstance(cortex_result, dict) or cortex_result.get("workerDefinitionId") != "AthenaSec_UnblockIP_1_0":
                raise ValueError("The rollback was not attributed to the dedicated local IPv4 responder.")

            if not expiry_store.reconcile_interrupted_expiry(
                expiry, now=now, observed_absent=True, rollback_confirmed=True,
            ):
                raise RuntimeError("Expiry changed during reconciliation.")
            audit_store.save_incident_event(IncidentAuditRecord(
                audit_id=audit_id,
                incident_id=expiry.incident_id,
                event_type="containment_expiry_reconciled",
                entity_type="containment_expiry",
                entity_id=expiry.expiry_id,
                message="Operator confirmed the expired block was absent from the dedicated IPv4 enforcement set.",
                details={
                    "observer": observer.strip(),
                    "evidence_source": "nftables ip athenasec blocked_ips",
                    "previous_status": expiry.status,
                    "previous_error": expiry.last_error,
                    "attempt_count": expiry.attempt_count,
                    "rollback_id": rollback.rollback_id,
                    "response_action_id": response.response_action_id,
                    "rollback_redispatched": False,
                },
                timestamp=now,
            ))
            response_store.record_cortex_recovery(response.response_action_id, "rollback_verified")
            return "reconciled"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotenv", type=Path, required=True)
    parser.add_argument("--expiry-id", required=True)
    parser.add_argument("--observer", required=True)
    parser.add_argument("--confirm-observed-absence", required=True, action="store_true")
    args = parser.parse_args()
    os.environ["ATHENASEC_POSTGRES_SCHEMA_BOOTSTRAP"] = "false"
    try:
        dsn = dotenv_values(args.dotenv, interpolate=False)["ATHENASEC_DATABASE_URL"]
        print(record_observed_expiry(dsn, args.expiry_id, observer=args.observer))
    except ValueError as error:
        raise SystemExit(str(error)) from None
    except Exception as error:
        raise SystemExit(f"Reconciliation could not be recorded ({type(error).__name__}).") from None


if __name__ == "__main__":
    main()
