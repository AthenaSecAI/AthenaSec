"""Reconcile recorded Cortex work through read-only observation."""

from datetime import datetime, timezone
from uuid import NAMESPACE_URL, uuid5

from httpx import TransportError

from app.schemas import ActionExecutionResultRecord, ActionRollbackRecord, IncidentCaseRecord
from app.services.containment.containment_expiry_worker import _validate_original_containment
from app.services.containment.containment_expiry import containment_expiry_id, ensure_containment_expiry
from app.services.execution.action_rollback import _rollback_id, record_restoration_observation
from app.services.execution.action_verification import _verification_id, verify_structured_action
from app.services.execution.structured_execution import _action_result_id
from app.services.cortex.enforcement_binding import action_binding_pin, verify_bound_restoration
from app.services.execution.target_operation_coordinator import normalize_containment_target


def _observe_absence(verifier, proposed):
    if verifier is None:
        return None
    try:
        observed = verify_bound_restoration(verifier, proposed)
        if (observed.status == "SUCCESS" and observed.details.get("target") == proposed.target
                and observed.details.get("blocked") is False):
            return observed
    except Exception:
        pass
    return None


def _record_unknown(store, action, proposed, reason, now):
    key = uuid5(NAMESPACE_URL, f"athenasec:cortex-recovery:{action.response_action_id}")
    case_id = f"CASE-{str(key).upper()}"
    if store.get_incident_case(case_id) is None:
        store.save_incident_case(IncidentCaseRecord(
            case_id=case_id,
            incident_id=action.incident_id,
            investigation_id=proposed.investigation_id,
            status="open",
            reason=reason,
            created_at=now,
            updated_at=now,
        ))
    return "unknown"


def reconcile_native_worker_launch_failure(*, store, coordinator, runtime, action_id):
    """Resolve an exact native launch failure without resubmitting the original action."""
    from app.services.audit.audit_service import create_incident_audit_record

    action = store.get_response_action(action_id)
    proposed = store.get_proposed_action(action.proposed_action_id) if action is not None else None
    if (action is None or action.status != "failed" or action.executor != "cortex"
            or proposed is None or proposed.incident_id != action.incident_id
            or proposed.action_type != "block_ip" or proposed.target_type != "ip"
            or action_binding_pin(proposed)):
        raise PermissionError("An exact recorded failed native containment is required.")
    with coordinator.try_hold(proposed.target) as acquired:
        if not acquired:
            raise RuntimeError("The containment target is currently busy. Retry only this recovery check.")
        status = store.cortex_recovery_outcome(action_id)
        if status == "launch_failed_absent":
            return {"response_action_id": action_id, "outcome": status}
        dispatch = store.get_cortex_dispatch(action_id)
        if (status != "unknown" or not dispatch or dispatch[0] != runtime.executor.client.responder_id
                or not runtime.executor.client.confirm_native_worker_open_denied(dispatch[1], proposed.target)):
            raise PermissionError("The exact Cortex job did not prove the known pre-execution worker failure.")
        observed = _observe_absence(runtime.verifier, proposed)
        if (observed is None or observed.details.get("verification_source") != "cortex_read_only_responder"
                or observed.details.get("responder_id") != runtime.verifier.client.responder_id
                or observed.details.get("responder_id") == dispatch[0]
                or observed.details.get("cortex_job_status") != "Success"
                or not isinstance(observed.details.get("cortex_job_id"), str)
                or observed.details["cortex_job_id"] == dispatch[1]):
            raise PermissionError("Independent verification did not establish exact managed firewall absence.")
        proof = {
            "response_action_id": action_id,
            "target": proposed.target,
            "previous_outcome": status,
            "outcome": "launch_failed_absent",
            "dispatch_responder_id": dispatch[0],
            "dispatch_job_id": dispatch[1],
            "verification_responder_id": observed.details["responder_id"],
            "verification_job_id": observed.details["cortex_job_id"],
        }
        audit = create_incident_audit_record(incident_id=action.incident_id,
            event_type="native_cortex_launch_failure_reconciled", entity_type="response_action",
            entity_id=action_id, message="The native worker failed before execution and the managed block is absent.",
            details=proof)
        store.record_native_launch_failure_resolution(action, dispatch, audit)
        return proof


def reconcile_cortex_action(
    *, store, expiry_store, coordinator, verifier, candidate, executor=None, rollback_executor=None, now=None,
):
    """Return a recorded outcome, or None when another worker owns the target."""
    now = now or datetime.now(timezone.utc)
    action_id = candidate.response_action_id
    proposed = store.get_proposed_action(candidate.proposed_action_id)
    if proposed is None or proposed.action_type != "block_ip":
        return None

    try:
        normalize_containment_target(proposed.target)
        if proposed.target_type not in {"ip", "network"} or (
            proposed.target_type == "network" and not action_binding_pin(proposed)
        ):
            raise ValueError
    except ValueError:
        outcome = _record_unknown(store, candidate, proposed, f"Cortex dispatch {action_id} has an invalid target.", now)
        store.record_cortex_recovery(action_id, outcome)
        return outcome

    with coordinator.try_hold(proposed.target) as acquired:
        if not acquired or store.cortex_recovery_outcome(action_id) in {"unknown", "rollback_absence_observed", "rollback_verified"}:
            return None
        action = store.get_response_action(action_id)
        if action is None or action.incident_id != proposed.incident_id or action.proposed_action_id != proposed.proposed_action_id:
            return None
        dispatch = store.get_cortex_dispatch(action_id)
        if action.status not in {"started", "completed"} and not (action.status == "failed" and dispatch):
            return None
        expiry = expiry_store.get_expiry(containment_expiry_id(response_action_id=action_id))
        if expiry and expiry.status != "FAILED" and (
            expiry.status != "CLAIMED" or expiry.lease_expires_at is None or expiry.lease_expires_at > now
        ):
            return None

        result = store.get_action_result(_action_result_id(action_id))
        if (result is None or result.status != "completed") and dispatch and hasattr(executor, "recover_receipt"):
            try:
                receipt = executor.recover_receipt(proposed, *dispatch)
            except TransportError:
                store.record_cortex_recovery(action_id, "dispatch_pending")
                return None
            except Exception:
                receipt = None
            else:
                # Cortex can still be running the saved job after AthenaSec restarts.
                # Leave the record eligible for a later recovery cycle.
                if receipt is None:
                    store.record_cortex_recovery(action_id, "dispatch_pending")
                    return None
            if receipt is not None and _is_conclusive_receipt(receipt.details):
                result = ActionExecutionResultRecord(
                    action_result_id=_action_result_id(action_id), response_action_id=action_id,
                    status="completed", message=receipt.message, details=receipt.details, recorded_at=now,
                )
                store.save_action_result(result)
        outcome = _reconcile(store, expiry_store, verifier, rollback_executor, action, proposed, result, expiry, now)
        store.record_cortex_recovery(action_id, outcome)
        return None if outcome == "rollback_pending" else outcome


def _is_conclusive_receipt(details):
    report = details.get("cortex_result")
    full = report.get("full") if isinstance(report, dict) else None
    return (
        isinstance(full, dict)
        and report.get("success") is True
        and report.get("status") != "DISPATCHED_UNVERIFIED"
        and full.get("status") != "DISPATCHED_UNVERIFIED"
    )


def _reconcile(store, expiry_store, verifier, rollback_executor, action, proposed, result, expiry, now):
    action_id = action.response_action_id
    if result is None or result.status != "completed" or result.response_action_id != action_id:
        observed = _observe_absence(verifier, proposed)
        note = " The managed block is currently absent." if observed else ""
        return _record_unknown(
            store, action, proposed,
            f"Cortex dispatch {action_id} has no conclusive execution receipt.{note} Analyst review required.",
            now,
        )

    verification_id = _verification_id(response_action_id=action_id, action_result_id=result.action_result_id)
    rollback_id = _rollback_id(
        response_action_id=action_id, verification_id=verification_id, rollback_action_type="unblock_ip",
    )
    rollback = store.get_action_rollback(rollback_id)
    if expiry is not None:
        try:
            _validate_original_containment(expiry=expiry, store=store)
        except ValueError:
            return _record_unknown(store, action, proposed, "The expiry history did not match its containment.", now)
        dispatch = store.get_cortex_dispatch(rollback_id)
        if dispatch and (rollback is None or rollback.status != "completed") and rollback_executor is not None:
            try:
                receipt = rollback_executor.recover_receipt(proposed, *dispatch)
            except TransportError:
                return "rollback_pending"
            except Exception:
                pass
            else:
                if receipt is None:
                    return "rollback_pending"
                if _is_conclusive_receipt(receipt.details):
                    rollback = ActionRollbackRecord(
                        rollback_id=rollback_id, response_action_id=action_id,
                        proposed_action_id=proposed.proposed_action_id, verification_id=verification_id,
                        rollback_action_type="unblock_ip", target=proposed.target, status="completed",
                        message=receipt.message, details=receipt.details, recorded_at=now,
                    )
                    store.save_action_rollback(rollback)
    if expiry or rollback is not None:
        observation = _observe_absence(verifier, proposed)
        observed_absent = observation is not None
        if expiry is not None:
            rollback_confirmed = (
                observed_absent and rollback is not None and rollback.status == "completed"
                and rollback.response_action_id == action_id and rollback.verification_id == verification_id
                and rollback.proposed_action_id == proposed.proposed_action_id
                and rollback.target == proposed.target and rollback.rollback_action_type == "unblock_ip"
                and expiry.response_action_id == action_id and expiry.target == proposed.target
            )
            if rollback_confirmed:
                record_restoration_observation(store, rollback, observation, observed_at=now)
            reconcile_expiry = getattr(expiry_store, "reconcile_interrupted_expiry", None)
            if reconcile_expiry is not None and (expiry.status == "CLAIMED" or rollback_confirmed):
                updated = reconcile_expiry(
                    expiry, now=now, observed_absent=observed_absent, rollback_confirmed=rollback_confirmed,
                )
                if not updated:
                    raise RuntimeError("Expiry changed during reconciliation")
                if rollback_confirmed:
                    return "rollback_verified"
        if observed_absent:
            _record_unknown(
                store, action, proposed,
                f"The managed block for {action_id} is absent. The cause of removal could not be confirmed.",
                now,
            )
            return "rollback_absence_observed"
        return _record_unknown(
            store, action, proposed,
            f"Cortex rollback for {action_id} could not be independently confirmed.",
            now,
        )

    if action.status != "completed":
        action = action.model_copy(update={"status": "completed"})
        store.save_response_action(action)
    verification = store.get_action_verification(verification_id)
    if verification is None and verifier is not None:
        verification = verify_structured_action(
            store=store, proposed_action=proposed, response_action=action,
            action_result=result, verifier=verifier, now=now, recovered=True,
        )
    if verification is not None and verification.status == "SUCCESS":
        try:
            expiry = ensure_containment_expiry(
                store=expiry_store, proposed_action=proposed, response_action=action, verification=verification,
            )
        except ValueError:
            expiry = None
        if expiry is not None:
            return "verified_expiry_recorded"
    return _record_unknown(
        store, action, proposed,
        f"Cortex execution {action_id} could not be independently verified with a valid expiry obligation.",
        now,
    )
