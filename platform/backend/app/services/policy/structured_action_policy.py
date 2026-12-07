from datetime import (
    datetime,
    timezone,
)
from app.services.response.structured_response_runtime import ensure_structured_incident_case

from app.schemas import (
    InvestigationResponse,
    PolicyDecision,
    ResponsePlan,
)
from app.services.storage.incident_response_store import (
    IncidentResponseStore,
)


STRUCTURED_POLICY_ID = (
    "POL-STRUCTURED-ACTION-V2"
)


def _requires_evidence_review(investigation: InvestigationResponse) -> bool:
    """Only unverified malicious investigations with no eligible action.

    A case is an analyst referral, never authorization to execute.
    """
    verification = investigation.analysis_verification
    prediction = investigation.ml_prediction
    return bool(
        investigation.incident_id is not None
        and investigation.investigation_id is not None
        and investigation.response_proposal is not None
        and not investigation.action_policy_decisions
        and not investigation.proposed_actions
        and verification is not None
        and verification.verified is False
        and prediction is not None
        and prediction.classification in {
            "brute_force", "privilege_misuse", "privilege_escalation",
        }
    )


def _response_planning_failed(investigation: InvestigationResponse) -> bool:
    return bool(
        investigation.incident_id is not None
        and investigation.investigation_id is not None
        and not investigation.proposed_actions
        and not investigation.action_policy_decisions
        and investigation.response_proposal_error in PLANNING_REVIEW_REASONS
    )


PLANNING_REVIEW_REASON = "The response proposal failed validation. Analyst review is required."
PLANNING_REVIEW_REASONS = {
    "validation_failed": PLANNING_REVIEW_REASON,
    "trusted_account_unavailable": (
        "No eligible account or session was established by trusted Manager evidence and current enrollment. "
        "Analyst review is required."
    ),
}


def apply_structured_action_policy(
    investigation: InvestigationResponse,
) -> InvestigationResponse:

    # ATHENASEC_UNVERIFIED_CASE_FINAL
    verification = getattr(investigation, "analysis_verification", None)
    ml_label = getattr(
        getattr(investigation, "ml_prediction", None),
        "classification", None,
    )
    ai_label = getattr(
        getattr(investigation, "analysis", None),
        "classification", None,
    )

    if (
        investigation.response_proposal is not None
        and not investigation.action_policy_decisions
        and verification is not None
        and not verification.verified
        and any(
            label is not None and label != "benign"
            for label in (ml_label, ai_label)
        )
    ):
        reason = "Unverified malicious investigation requires analyst review."
        return investigation.model_copy(
            update={
                "policy_decision": PolicyDecision(
                    policy_id="POL-STRUCTURED-ACTION-V2",
                    policy_name="Structured Action Policy",
                    matched=False,
                    response_allowed=False,
                    actions=[],
                    reason=reason,
                ),
                "response_plan": ResponsePlan(
                    policy_id="POL-STRUCTURED-ACTION-V2",
                    actions=[],
                    response_allowed=False,
                    status="create_case",
                    reason=reason,
                ),
            }
        )

    if (
        investigation.response_proposal
        is None
    ):
        return investigation

    decisions = list(
        investigation
        .action_policy_decisions
    )

    outcomes = {
        decision.outcome
        for decision in decisions
    }

    if "NOT_ALLOWED" in outcomes:
        status = "create_case"

        reason = (
            "At least one structured "
            "response action was denied "
            "by deterministic action "
            "policy."
        )

    elif (
        "APPROVAL_REQUIRED"
        in outcomes
    ):
        status = "awaiting_approval"

        reason = (
            "At least one structured "
            "response action requires "
            "exact-action human approval."
        )

    elif (
        decisions
        and outcomes
        == {
            "AUTO_ALLOWED",
        }
    ):
        status = (
            "ready_for_structured_execution"
        )

        reason = (
            "Structured response actions "
            "were automatically authorized "
            "by deterministic action policy. "
            "Execution remains on the "
            "structured Cortex path."
        )

    elif _response_planning_failed(investigation):
        status = "create_case"
        reason = PLANNING_REVIEW_REASONS[investigation.response_proposal_error]

    elif not decisions:
        status = (
            "create_case" if _requires_evidence_review(investigation)
            else "no_action"
        )

        reason = (
            "Unverified malicious investigation requires analyst review."
            if _requires_evidence_review(investigation)
            else "No structured response action was eligible for policy evaluation."
        )

    else:
        status = "create_case"

        reason = (
            "Structured response policy "
            "state was inconsistent and "
            "was denied fail-closed."
        )

    legacy_policy = PolicyDecision(
        policy_id=(
            STRUCTURED_POLICY_ID
        ),
        policy_name=(
            "Structured Action Policy"
        ),
        matched=bool(
            decisions
        ),
        response_allowed=False,
        actions=[],
        reason=reason,
    )

    response_plan = ResponsePlan(
        policy_id=(
            STRUCTURED_POLICY_ID
        ),
        actions=[],
        response_allowed=False,
        status=status,
        reason=reason,
    )

    return investigation.model_copy(
        update={
            "policy_decision": (
                legacy_policy
            ),
            "response_plan": (
                response_plan
            ),
        }
    )


def process_structured_policy_outcomes(
    *,
    investigation: InvestigationResponse,
    store: IncidentResponseStore,
    now: datetime | None = None,
) -> dict[str, object]:
    if (
        investigation.response_proposal
        is None
    ):
        return {
            "outcome": "legacy",
        }

    decisions = list(
        investigation
        .action_policy_decisions
    )

    denied = [
        decision
        for decision in decisions
        if (
            decision.outcome
            == "NOT_ALLOWED"
        )
    ]

    if denied:
        if (
            investigation.incident_id
            is None
            or investigation
            .investigation_id
            is None
        ):
            raise ValueError(
                "A denied structured action "
                "requires incident and "
                "investigation identity."
            )

        if now is None:
            now = datetime.now(
                timezone.utc
            )

        reason = "; ".join(
            decision.reason
            for decision in denied
        )

        case = ensure_structured_incident_case(
            store=store,
            incident_id=investigation.incident_id,
            investigation_id=investigation.investigation_id,
            policy_decision_id=denied[0].decision_id,
            reason=reason,
            now=now,
        )

        return {
            "outcome": "case_created",
            "case": case,
        }

    if any(
        decision.outcome
        == "APPROVAL_REQUIRED"
        for decision in decisions
    ):
        return {
            "outcome": (
                "awaiting_approval"
            ),
        }

    if any(
        decision.outcome
        == "AUTO_ALLOWED"
        for decision in decisions
    ):
        return {
            "outcome": (
                "auto_allowed"
            ),
        }

    planning_failed = _response_planning_failed(investigation)
    if planning_failed or _requires_evidence_review(investigation):
        if now is None:
            now = datetime.now(timezone.utc)
        case = ensure_structured_incident_case(
            store=store,
            incident_id=investigation.incident_id,
            investigation_id=investigation.investigation_id,
            policy_decision_id=None,
            reason=PLANNING_REVIEW_REASON if planning_failed else (
                "Unverified malicious investigation: automated response withheld; "
                "missing or conflicting evidence requires analyst review."
            ),
            now=now,
        )
        return {"outcome": "case_created", "case": case}

    return {"outcome": "no_action"}
