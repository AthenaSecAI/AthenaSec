import ipaddress
from app.services.policy.action_catalogue import TIER2_CAPS
from app.services.cortex.enforcement_binding import canonical_containment
import re
from datetime import datetime
from uuid import (
    NAMESPACE_URL,
    uuid5,
)

from app.graph.state import (
    InvestigationState,
)
from app.schemas import (
    ProposedActionRecord,
    ResponseActionProposal,
    StructuredResponseProposal,
)


ACCOUNT_PATTERN = re.compile(
    r"\b(?:"
    r"target_user|"
    r"source_user|"
    r"dstuser|"
    r"srcuser|"
    r"user"
    r")\s*=\s*"
    r"([A-Za-z0-9_.@\\-]+)",
    re.IGNORECASE,
)


ENDPOINT_PATTERN = re.compile(
    r"\b(?:"
    r"agent_id|"
    r"agent_name|"
    r"hostname|"
    r"host|"
    r"endpoint|"
    r"device|"
    r"machine"
    r")\s*=\s*"
    r"([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)


EXPECTED_TARGET_TYPE = {
    "block_ip": "ip",
    "lock_account": "account",
    "capture_telemetry": "endpoint",
    "get_asset_context": "endpoint",
    "get_logs": "endpoint",
    "isolate_host": "endpoint",
    "suspend_user_session": "account",
    "kill_process": "other",  # Strict PID identifier, not a shell command.
    "quarantine_file": "other",  # SHA256 only, never a user-supplied path.
    "reset_password": "account",
}


def _normalized(
    value,
) -> str | None:
    if not isinstance(
        value,
        str,
    ):
        return None

    value = value.strip()

    if not value:
        return None

    return value.lower()


def _grounded_ips(
    state: InvestigationState,
) -> set[str]:
    values: set[str] = set()

    alert = state["alert"]

    metadata_ip = (
        alert.metadata.get(
            "source_ip"
        )
    )

    if isinstance(
        metadata_ip,
        str,
    ):
        try:
            values.add(
                str(
                    ipaddress.ip_address(
                        metadata_ip.strip()
                    )
                )
            )
        except ValueError:
            pass

    for record in state.get(
        "evidence_records",
        [],
    ):
        words = re.findall(
            r"(?<![\d.])"
            r"(?:\d{1,3}\.){3}\d{1,3}"
            r"(?!\d|\.\d)",
            record.content,
        )

        for word in words:
            try:
                values.add(
                    str(
                        ipaddress.ip_address(
                            word
                        )
                    )
                )
            except ValueError:
                continue

    return values


def _grounded_accounts(
    state: InvestigationState,
) -> set[str]:
    values: set[str] = set()

    alert = state["alert"]

    for key in (
        "target_user",
        "source_user",
    ):
        value = _normalized(
            alert.metadata.get(
                key
            )
        )

        if value:
            values.add(
                value
            )

    for record in state.get(
        "evidence_records",
        [],
    ):
        values.update(
            match.lower()
            for match
            in ACCOUNT_PATTERN.findall(
                record.content
            )
        )

    return values


def _grounded_endpoints(
    state: InvestigationState,
) -> set[str]:
    values: set[str] = set()

    alert = state["alert"]

    for key in (
        "agent_id",
        "agent_name",
    ):
        value = _normalized(
            alert.metadata.get(
                key
            )
        )

        if value:
            values.add(
                value
            )

    for record in state.get(
        "evidence_records",
        [],
    ):
        values.update(
            match.lower()
            for match
            in ENDPOINT_PATTERN.findall(
                record.content
            )
        )

    return values


def _validate_evidence_refs(
    action: ResponseActionProposal,
    state: InvestigationState,
) -> None:
    available = {
        record.evidence_id
        for record in state.get(
            "evidence_records",
            [],
        )
    }

    missing = [
        evidence_id
        for evidence_id
        in action.evidence_refs
        if evidence_id
        not in available
    ]

    if missing:
        raise ValueError(
            "Response proposal references "
            "unavailable evidence: "
            + ", ".join(
                missing
            )
        )


def _validate_action(
    action: ResponseActionProposal,
    state: InvestigationState,
) -> None:
    expected_target_type = (
        EXPECTED_TARGET_TYPE[
            action.action_type
        ]
    )

    if action.target_type != expected_target_type and not (
        action.action_type == "block_ip" and action.target_type == "network"
    ):
        raise ValueError(
            "Response proposal target type "
            f"for {action.action_type} "
            f"must be {expected_target_type}."
        )

    _validate_evidence_refs(
        action,
        state,
    )

    manager_targets = state.get("manager_proposal_targets")
    manager_operations = {"lock_account", "kill_process", "reset_password", "suspend_user_session", "quarantine_file"}
    scoped_manager_target = manager_targets is not None and action.action_type in manager_operations
    if scoped_manager_target and manager_targets.get(action.action_type) != action.target:
        raise ValueError("Manager action does not match a configured trusted proposal target.")

    if action.action_type == "block_ip":
        if action.duration_minutes is None:
            raise ValueError(
                "block_ip requires a temporary "
                "duration."
            )

        if action.target_type == "network":
            network = canonical_containment(action.target, "network")
            if not any(ipaddress.ip_address(value) in network for value in _grounded_ips(state)):
                raise ValueError("Range contains no observed source address.")
            return

        try:
            target = str(
                ipaddress.ip_address(
                    action.target
                )
            )

        except ValueError as exc:
            raise ValueError(
                "block_ip target must be "
                "a valid IP address."
            ) from exc

        if target not in _grounded_ips(
            state
        ):
            raise ValueError(
                "block_ip target is not grounded "
                "in the supplied alert or evidence."
            )

        return

    if action.action_type == "lock_account":
        if action.duration_minutes is None:
            raise ValueError(
                "lock_account requires a "
                "temporary duration."
            )
        if action.duration_minutes > TIER2_CAPS["lock_account"].max_minutes:
            raise ValueError("Account lock exceeds the recovery duration cap.")

        target = _normalized(
            action.target
        )

        if (
            target is None
            or (not scoped_manager_target and target not in _grounded_accounts(state))
        ):
            raise ValueError(
                "lock_account target is not grounded "
                "in the supplied alert or evidence."
            )

        return

    if action.action_type in {"capture_telemetry", "get_asset_context", "get_logs"}:
        if (
            action.duration_minutes
            is not None
        ):
            raise ValueError(
                "capture_telemetry does not "
                "accept a duration."
            )

        target = _normalized(
            action.target
        )

        if (
            target is None
            or target
            not in _grounded_endpoints(
                state
            )
        ):
            raise ValueError(
                "capture_telemetry target is "
                "not grounded in the supplied "
                "alert or evidence."
            )

        return

    # Strictly evidence-grounded high-impact requests. These may be proposed
    # only; the existing Cortex executor continues to reject them fail-closed.
    if action.action_type in {"isolate_host", "suspend_user_session"}:
        if action.duration_minutes is None:
            raise ValueError("Temporary containment action requires a duration.")
        cap = 240 if action.action_type == "isolate_host" else 60
        if action.duration_minutes > cap:
            raise ValueError("Temporary containment exceeds the action duration cap.")
        grounded = (
            _grounded_endpoints(state) if action.action_type == "isolate_host"
            else _grounded_accounts(state)
        )
        if not scoped_manager_target and _normalized(action.target) not in grounded:
            raise ValueError("Containment target is not grounded in evidence.")
        return

    if action.action_type == "reset_password":
        if action.duration_minutes is not None:
            raise ValueError("reset_password does not accept a duration.")
        if not scoped_manager_target and _normalized(action.target) not in _grounded_accounts(state):
            raise ValueError("Account target is not grounded in evidence.")
        return

    if action.action_type == "kill_process":
        if action.duration_minutes is not None:
            raise ValueError("kill_process does not accept a duration.")
        # Require explicit PID evidence, not an arbitrary command or process name.
        target = action.target
        if not re.fullmatch(r"[1-9][0-9]{0,8}", target):
            raise ValueError("kill_process requires a numeric PID target.")
        if not scoped_manager_target and not any(re.search(r"(?<![A-Za-z_])pid\s*=\s*" + re.escape(target) + r"(?![0-9])", item.content, re.I)
                   for item in state.get("evidence_records", [])):
            raise ValueError("Process PID is not grounded in evidence.")
        return

    if action.action_type == "quarantine_file":
        if action.duration_minutes is not None:
            raise ValueError("quarantine_file does not accept a duration.")
        # Opaque SHA256 identity; files must be resolved using a trusted asset
        # inventory in a future executor, never an agent-supplied filesystem path.
        digest = action.target.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("quarantine_file requires a SHA256 file identity.")
        if not scoped_manager_target and not any(re.search(r"(?<![A-Za-z_])sha256\s*=\s*" + re.escape(digest) + r"(?![0-9a-f])", item.content, re.I)
                   for item in state.get("evidence_records", [])):
            raise ValueError("File hash is not grounded in evidence.")
        return

    raise ValueError(
        "Unsupported response proposal action."
    )


def validate_response_proposal(
    *,
    proposal: StructuredResponseProposal,
    state: InvestigationState,
) -> None:
    verification = state.get(
        "analysis_verification"
    )

    if (
        verification is None
        or not verification.verified
    ):
        raise ValueError(
            "Response proposal requires a "
            "verified investigation analysis."
        )

    for action in proposal.actions:
        _validate_action(
            action,
            state,
        )


def _action_parameters(
    action: ResponseActionProposal,
) -> dict[str, object]:
    if (
        action.duration_minutes
        is None
    ):
        return {}

    return {
        "duration_minutes": (
            action.duration_minutes
        ),
    }


def _rollback_fields(
    action: ResponseActionProposal,
) -> tuple[
    bool,
    str | None,
    dict[str, object],
]:
    if action.action_type == "block_ip":
        return (
            True,
            "unblock_ip",
            {},
        )

    if action.action_type == "lock_account":
        return (
            True,
            "unlock_account",
            {},
        )

    if action.action_type == "isolate_host":
        return (True, "restore_host", {})

    if action.action_type == "suspend_user_session":
        return (True, "resume_user_session", {})

    # Process termination and password rotation cannot be blindly reversed.
    # File restoration needs independently verified recoverable originals and
    # is deliberately NOT enabled until that contract is implemented.
    return (False, None, {})


def _proposed_action_id(
    *,
    incident_id: str,
    investigation_id: str,
    sequence: int,
    action: ResponseActionProposal,
) -> str:
    value = uuid5(
        NAMESPACE_URL,
        (
            "athenasec-proposed-action:"
            f"{incident_id}:"
            f"{investigation_id}:"
            f"{sequence}:"
            f"{action.action_type}:"
            f"{action.target}:"
            f"{action.duration_minutes}"
        ),
    )

    return (
        "PACT-"
        f"{str(value).upper()}"
    )


def build_proposed_action_records(
    *,
    proposal: StructuredResponseProposal,
    incident_id: str,
    investigation_id: str,
    proposed_at: datetime,
) -> list[ProposedActionRecord]:
    records: list[
        ProposedActionRecord
    ] = []

    for sequence, action in enumerate(
        proposal.actions,
        start=1,
    ):
        (
            reversible,
            rollback_action_type,
            rollback_parameters,
        ) = _rollback_fields(
            action
        )

        records.append(
            ProposedActionRecord(
                proposed_action_id=(
                    _proposed_action_id(
                        incident_id=incident_id,
                        investigation_id=(
                            investigation_id
                        ),
                        sequence=sequence,
                        action=action,
                    )
                ),
                incident_id=incident_id,
                investigation_id=(
                    investigation_id
                ),
                action_type=(
                    action.action_type
                ),
                target_type=(
                    action.target_type
                ),
                target=action.target,
                parameters=(
                    _action_parameters(
                        action
                    )
                ),
                reversible=reversible,
                rollback_action_type=(
                    rollback_action_type
                ),
                rollback_parameters=(
                    rollback_parameters
                ),
                reason=action.reason,
                proposed_at=proposed_at,
            )
        )

    return records