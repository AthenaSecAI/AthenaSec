from langchain_core.exceptions import OutputParserException
from collections.abc import Callable
from socket import gethostname
import logging


from app.services.cortex.enforcement_binding import load_enforcement_bindings

from app.graph.state import (
    InvestigationState,
)
from app.schemas import (
    StructuredResponseProposal,
)
from app.services.response.response_proposal import (
    validate_response_proposal,
)


ResponseProposer = Callable[
    [str],
    StructuredResponseProposal,
]



def _select_planning_evidence(state):
    """Bound repetitive brute-force evidence for response planning only."""
    import ipaddress
    import re

    records = list(state.get("evidence_records", []))

    if state["analysis"].classification != "brute_force":
        return records, False

    verification = state.get("analysis_verification")

    if verification is None or not verification.verified:
        return records, False

    source_ip = state["alert"].metadata.get("source_ip")

    try:
        ipaddress.ip_address(source_ip)
    except (ValueError, TypeError):
        return records, False

    pattern = re.compile(
        r"(?<![0-9A-Fa-f:.])"
        + re.escape(source_ip)
        + r"(?![0-9A-Fa-f:.])"
    )

    limits = {
        "alert": 1,
        "authentication_history": 3,
        "source_network_context": 3,
        "source_endpoint_context": 3,
    }

    selected = []
    counts = {}

    for record in records:
        kind = record.evidence_type

        # Preserve other evidence categories and unrelated observations.
        if kind not in limits or not pattern.search(record.content):
            selected.append(record)
            continue

        if counts.get(kind, 0) >= limits[kind]:
            continue

        selected.append(record)
        counts[kind] = counts.get(kind, 0) + 1

    if not counts.get("authentication_history"):
        return records, False

    if not (
        counts.get("source_network_context", 0)
        or counts.get("source_endpoint_context", 0)
    ):
        return records, False

    return selected, True


def build_response_proposal_context(
    state: InvestigationState,
) -> str:
    analysis = state["analysis"]
    planning_evidence, compact = _select_planning_evidence(state)
    summary = analysis.summary[:1000] if compact else analysis.summary

    risk = state[
        "risk_assessment"
    ]

    alert = state["alert"]

    lines = [
        "VERIFIED ANALYSIS",
        (
            "classification="
            f"{analysis.classification}"
        ),
        (
            "confidence="
            f"{analysis.confidence}"
        ),
        (
            "summary="
            f"{summary}"
        ),
        "",
        "INCIDENT RISK",
        (
            "score="
            f"{risk.score}"
        ),
        (
            "band="
            f"{risk.band}"
        ),
        "",
        "GROUNDABLE ALERT METADATA",
    ]

    for key in (
        "source_ip",
        "source_user",
        "target_user",
        "agent_id",
        "agent_name",
    ):
        value = alert.metadata.get(
            key
        )

        if value is not None:
            lines.append(
                f"{key}={value}"
            )

    if getattr(alert, "source", None) == "wazuh":
        hostname = gethostname()
        try:
            bindings = load_enforcement_bindings()
        except (OSError, ValueError):
            bindings = {}
        allowed = sorted({
            prefix for binding in bindings.values() for prefix in binding.ranges
            if binding.matches(alert.metadata, prefix, "network", hostname)
        })
        if allowed:
            lines.append("Explicitly enrolled range targets requiring administrator approval: " + ", ".join(allowed))
            lines.append("Use block_ip with target_type=network and a duration of 1–5 minutes only when the evidence justifies the exact enrolled prefix.")

    if "manager_proposal_targets" in state:
        targets = state["manager_proposal_targets"]
        lines.append("Manager host operations eligible for proposal only, subject to exact human approval:")
        lines.extend(f"{operation} requires exact target {target}" for operation, target in sorted(targets.items()))
        if "lock_account" in targets:
            lines.append("For lock_account, use target_type=account and an integer duration from 1 to 60 minutes.")
        else:
            lines.append("Do not propose lock_account. An observed username alone does not establish enrollment.")
        if not targets:
            lines.append("No Manager host operation is eligible for proposal.")

    lines.extend(
        [
            "",
            "AVAILABLE EVIDENCE RECORDS",
        ]
    )

    for record in planning_evidence:
        lines.append(
            (
                f"[{record.evidence_id}] "
                f"type={record.evidence_type}; "
                f"source={record.source}; "
                f"content={record.content}"
            )
        )

    if compact:
        lines.extend([
            "",
            "RESPONSE PLANNING:",
            "Evidence shown is a bounded selection of verified observations.",
            (
                "For verified privilege misuse, evaluate containment "
                "of the exact eligible account identified by trusted evidence. "
                "If no eligible target exists, return no action."
                if analysis.classification == "privilege_misuse"
                else
                "For verified brute force, evaluate whether temporary "
                "containment of the observed source IP is justified. "
                "If justified, consider a five-minute block_ip proposal."
                if analysis.classification == "brute_force"
                else
                "Select only proportionate actions justified by verified evidence."
            ),
            "Otherwise explain why no action is appropriate.",
            "Use exact supplied evidence IDs.",
            "Keep the summary concise and avoid repetition.",
            "Authorization remains exclusively with the policy engine.",
        ])

    return "\n".join(
        lines
    )


def make_response_proposal_node(
    proposer: ResponseProposer,
):
    def propose_response(
        state: InvestigationState,
    ) -> InvestigationState:
        verification = state.get(
            "analysis_verification"
        )

        if (
            verification is None
            or not verification.verified
        ):
            return {
                "response_proposal": (
                    StructuredResponseProposal(
                        summary=(
                            "No response action was "
                            "proposed because the "
                            "analysis was not verified."
                        ),
                        actions=[],
                    )
                ),
                "status": (
                    "response_proposal_blocked"
                ),
            }

        manager_targets = state.get("manager_proposal_targets")
        alert = state["alert"]
        if (
            manager_targets is not None
            and alert.source == "wazuh"
            and alert.metadata.get("decoder_name") == "sudo"
            and state["analysis"].classification == "privilege_misuse"
            and not manager_targets
        ):
            return {
                "response_proposal": StructuredResponseProposal(
                    summary=(
                        "No account containment was proposed. The trusted Manager evidence and "
                        "current enrollment did not establish an eligible account or session."
                    ),
                    actions=[],
                ),
                "status": "response_proposal_blocked",
                "response_proposal_error": "trusted_account_unavailable",
            }

        context = build_response_proposal_context(state)

        planning_evidence, _ = _select_planning_evidence(state)
        planning_state = dict(state)
        planning_state["evidence_records"] = planning_evidence

        for attempt in range(2):
            prompt = context

            if attempt:
                prompt += (
                    "\\n\\nCORRECTION REQUIRED: Your previous response "
                    "failed deterministic action validation. "
                    "For block_ip, target_type must be ip or an explicitly enrolled network and "
                    "duration_minutes MUST be an INTEGER from 1 to 1440. "
                    "For temporary SSH containment, propose "
                    "duration_minutes=5 when justified by evidence. "
                    "Never use null for a block_ip duration. "
                    "Use only exact supplied evidence IDs. "
                    "Never invent targets or propose credential resets "
                    "solely because SSH authentication failed. "
                    "For Manager host actions, use only an eligible operation and its "
                    "exact listed target, with the specified target type and duration. "
                    "Collection, process termination, password reset and quarantine "
                    "must omit duration_minutes or set it to null. "
                    "Return actions=[] if no valid action is justified."
                )

            try:
                proposal = proposer(prompt)

                validate_response_proposal(
                    proposal=proposal,
                    state=planning_state,
                )

                validate_response_proposal(
                    proposal=proposal,
                    state=state,
                )

            except (ValueError, OutputParserException) as error:
                if attempt == 0:
                    continue

                logging.getLogger(__name__).info(
                    "Response planning blocked (%s) after correction for alert %s.",
                    type(error).__name__, getattr(state["alert"], "alert_id", "unknown"),
                )
                return {
                    "response_proposal": StructuredResponseProposal(
                        summary=(
                            "AI response failed deterministic validation "
                            "after correction; analyst review required."
                        ),
                        actions=[],
                    ),
                    "status": "response_proposal_blocked",
                    "response_proposal_error": "validation_failed",
                }

            break

        return {
            "response_proposal": proposal,
            "status": "response_proposed",
        }

    return propose_response