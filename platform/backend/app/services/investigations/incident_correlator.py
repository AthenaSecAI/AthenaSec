from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import re

from uuid import (
    NAMESPACE_URL,
    uuid5,
)

from app.schemas import (
    AlertCorrelationFingerprint,
    AttackPrediction,
    IncidentAlertRecord,
    IncidentCorrelationDecision,
    IncidentCorrelationProfile,
    IncidentRecord,
    SecurityAlertInput,
)
from app.services.investigations.incident_correlation import (
    DEFAULT_CORRELATION_WINDOW,
    build_alert_correlation_fingerprint,
    build_initial_correlation_profile,
    evaluate_correlation,
    update_correlation_profile,
)
from app.services.investigations.investigation_store import (
    InvestigationStore,
)


_AMBIGUOUS = object()


ACTIVE_INCIDENT_STATUSES = {
    "open",
    "contained",
}


SSH_AGGREGATE_RULES = frozenset({"2502", "5712", "5720", "5763"})
SSH_INDIVIDUAL_RULES = frozenset({"5710", "5716", "5760"})
AUTH_FAILURE_GROUPS = frozenset({"authentication_failures", "authentication_failed"})


def ssh_authentication_kind(metadata):
    groups = set(metadata.get("rule_groups") or ())
    decoder = str(metadata.get("decoder_name") or "").casefold()
    parent = str(metadata.get("decoder_parent") or "").casefold()
    program = str(metadata.get("program_name") or "").casefold()
    if "sudo" in {program, decoder, parent} or "sudo" in groups:
        return None
    if program and program != "sshd":
        return None
    if not (program == "sshd" or "sshd" in {decoder, parent} or "sshd" in groups):
        return None
    if "authentication_success" in groups and not groups & AUTH_FAILURE_GROUPS:
        return "success"
    if not groups & AUTH_FAILURE_GROUPS:
        return None
    rule = str(metadata.get("rule_id") or "")
    frequency = metadata.get("rule_frequency")
    if (rule in SSH_AGGREGATE_RULES or metadata.get("previous_output")
            or isinstance(frequency, int) and frequency > 1):
        return "aggregate"
    if rule == "5503" or decoder == "pam":
        return "supporting"
    return "individual" if rule in SSH_INDIVIDUAL_RULES else "failure"


def is_authentication_success(metadata):
    return ssh_authentication_kind(metadata) == "success"


def ssh_failure_scope(metadata):
    """Scope analytics to a confirmed endpoint or an exact Manager collection stream."""
    if ssh_authentication_kind(metadata) is None or metadata.get("normalization_conflicts"):
        return None
    try:
        source = str(ip_address(metadata.get("source_ip")))
    except ValueError:
        return None
    agent = metadata.get("agent_id")
    if not agent:
        return None
    destination = metadata.get("destination_ip")
    host = metadata.get("event_hostname")
    account = metadata.get("target_user")
    if str(agent) == "000":
        if not (destination or host):
            manager = metadata.get("wazuh_manager_name")
            if (metadata.get("location") != "/var/log/auth.log" or not account
                    or not isinstance(manager, str) or not manager):
                return None
            # A collector identity groups its records for analysis only.
            host = f"collector:{manager.casefold()}:/var/log/auth.log"
    else:
        host = host or metadata.get("agent_name")
        if not (destination or host or metadata.get("agent_ip")):
            return None
        destination = destination or (metadata.get("agent_ip") if not host else None)
    return (
        source, str(agent), str(destination or ""), str(host or "").casefold(),
        str(metadata.get("destination_port") or ""), str(account or ""),
    )


def wazuh_event_scope(metadata):
    if metadata.get("normalization_conflicts"):
        return None
    packet = metadata.get("network_observation")
    if packet:
        agent = metadata.get("agent_id")
        host = metadata.get("event_hostname") or metadata.get("agent_name")
        if not agent or (str(agent) == "000" and not host):
            return None
        return (
            "wazuh_network_observation", packet["source_ip"], packet["destination_ip"],
            packet["transport_protocol"], packet["destination_port"], str(agent), str(host or "").casefold(),
        )
    ssh = ssh_failure_scope(metadata)
    if ssh is not None:
        return ("ssh_authentication_failure", *ssh)
    # Each other rule has its own stream. Missing identity data cannot justify a merge.
    agent = metadata.get("agent_id")
    rule = metadata.get("rule_id")
    user = metadata.get("target_user") or metadata.get("source_user")
    actor = metadata.get("source_user")
    groups = metadata.get("rule_groups") or []
    if str(agent) == "000" and "sshd" in groups and not (
        metadata.get("destination_ip") or metadata.get("event_hostname")
    ):
        return None
    source_value = metadata.get("source_ip")
    if not source_value and agent and rule and user and (
        "sudo" in groups or "privilege_escalation" in groups
        or metadata.get("decoder_name") == "sudo"
    ):
        asset = metadata.get("destination_ip") or metadata.get("event_hostname")
        if not asset and str(agent) != "000":
            asset = metadata.get("agent_ip") or metadata.get("agent_name")
        if asset:
            return (
                "wazuh_local_privilege", str(rule), str(agent), str(asset),
                str(user), str(actor or ""), str(metadata.get("target_group") or ""),
                str(metadata.get("command") or ""), str(metadata.get("location") or ""),
            )
    try:
        source = str(ip_address(metadata.get("source_ip")))
        destination = metadata.get("destination_ip")
        if not destination and str(agent) != "000":
            destination = metadata.get("agent_ip")
        destination = str(ip_address(destination))
    except ValueError:
        return None
    if not agent or not rule:
        return None
    return (
        "wazuh_rule", str(rule), str(agent), source, destination,
        str(metadata.get("destination_port") or ""), str(user or ""), str(actor or ""),
        str(metadata.get("target_group") or ""), str(metadata.get("command") or ""),
        str(metadata.get("location") or ""),
    )


def authentication_attempt_summary(records):
    """Count individual records and match aggregate evidence only when unambiguous."""
    individuals = {}
    aggregates = []
    supporting = 0
    largest_reported = None
    largest_frequency = None
    for record in records:
        metadata = record.metadata
        scope = ssh_failure_scope(metadata)
        kind = ssh_authentication_kind(metadata)
        if scope is None or kind in {None, "success"}:
            continue
        frequency = metadata.get("rule_frequency")
        if type(frequency) is int and frequency > 1:
            largest_frequency = max(largest_frequency or 0, frequency)
        measured = re.search(r"\b(\d+)\s+incorrect password attempts?\b", record.event_text, re.IGNORECASE)
        reported = int(measured.group(1)) if measured and len(measured.group(1)) <= 9 else None
        if kind == "aggregate" or (reported is not None and reported > 1):
            aggregates.append((scope, record))
            if reported is not None and reported > 1:
                largest_reported = max(largest_reported or 0, reported)
        elif kind == "individual":
            identity = str(metadata.get("wazuh_alert_id") or record.alert_id)
            individuals.setdefault(identity, (scope, record))
        else:
            supporting += 1

    if not individuals and not aggregates and not supporting:
        return None

    by_text = {}
    for scope, record in individuals.values():
        by_text.setdefault((scope, record.event_text.strip()), []).append(record.observed_at)

    matched = 0
    for scope, record in aggregates:
        previous = record.metadata.get("previous_output")
        if not isinstance(previous, str):
            continue
        lines = [line.strip() for line in previous.splitlines() if line.strip()]
        if not lines or len(lines) > 200 or len(lines) != len(set(lines)):
            continue
        current_line = record.event_text.strip()
        if current_line and current_line not in lines:
            lines.append(current_line)
        if all(
            sum(observed <= record.observed_at for observed in by_text.get((scope, line), ())) == 1
            for line in lines
        ):
            matched += 1

    return {
        "confirmed_individual_events": len(individuals),
        "aggregate_records": len(aggregates),
        "supporting_failure_records": supporting,
        "matched_aggregate_records": matched,
        "largest_reported_aggregate": largest_reported,
        "largest_rule_reported_frequency": largest_frequency,
        "certainty": "overlap_unknown" if supporting or matched < len(aggregates) else "confirmed",
    }


def _build_incident_id(
    alert_id: str,
) -> str:
    incident_uuid = uuid5(
        NAMESPACE_URL,
        (
            "athenasec-incident:"
            f"{alert_id}"
        ),
    )

    return (
        "INC-"
        f"{str(incident_uuid).upper()}"
    )


def _build_incident_title(
    classification: str,
) -> str:
    titles = {
        "brute_force": (
            "Brute force activity"
        ),
        "privilege_misuse": (
            "Privilege misuse activity"
        ),
        "privilege_escalation": (
            "Privilege escalation activity"
        ),
        "unknown": (
            "Unclassified security activity"
        ),
        "benign": (
            "Benign security activity"
        ),
    }

    return titles.get(
        classification,
        "Security activity",
    )


def _build_incident_alert(
    *,
    incident_id: str,
    alert: SecurityAlertInput,
    prediction: AttackPrediction,
    observed_at,
    original_event=None,
) -> IncidentAlertRecord:
    metadata = dict(alert.metadata)
    metadata.setdefault("event_ml_prediction", prediction.model_dump(mode="json"))
    if original_event is not None:
        metadata["original_wazuh_event"] = original_event
    return IncidentAlertRecord(
        incident_id=incident_id,
        alert_id=alert.alert_id,
        source=alert.source,
        event_text=alert.event_text,
        metadata=metadata,
        observed_at=observed_at,
        recorded_at=datetime.now(timezone.utc),
    )


def _load_existing_decision(
    *,
    alert: SecurityAlertInput,
    store: InvestigationStore,
) -> IncidentCorrelationDecision | None:
    stored_alert = (
        store.get_incident_alert(
            alert.alert_id
        )
    )

    if stored_alert is None:
        return None

    incident = store.get_incident(
        stored_alert.incident_id
    )

    if incident is None:
        raise RuntimeError(
            "Stored incident alert references "
            "a missing incident."
        )

    profile = (
        store.get_correlation_profile(
            incident.incident_id
        )
    )

    if profile is None:
        raise RuntimeError(
            "Stored incident alert references "
            "an incident without a "
            "correlation profile."
        )

    return IncidentCorrelationDecision(
        incident=incident,
        alert=stored_alert,
        profile=profile,
        created_new_incident=False,
        duplicate_alert=True,
        correlation_score=0,
        correlation_reasons=[
            "alert_already_correlated",
        ],
    )


def _native_flow(metadata, kind):
    if (metadata.get("native_observation_kind") != kind
            or metadata.get("agent_id") != "000"
            or metadata.get("normalization_conflicts")
            or not metadata.get("observed_enforcement_host")):
        return None
    if kind == "journal":
        if ssh_failure_scope(metadata) is None:
            return None
        fields = metadata
    else:
        fields = metadata.get("network_observation") or {}
        if fields.get("transport_protocol") != "tcp":
            return None
    try:
        peer = ip_address(fields.get("source_ip"))
        destination = ip_address(fields.get("destination_ip"))
        source_port = int(fields.get("source_port"))
        destination_port = int(fields.get("destination_port"))
    except (ValueError, TypeError):
        return None
    if peer.version != destination.version or not all(1 <= port <= 65535 for port in (source_port, destination_port)):
        return None
    return metadata["observed_enforcement_host"].casefold(), peer, source_port, destination, destination_port


def _find_native_ssh_packet_match(store, fingerprint, metadata, *, incoming="kernel"):
    """Link a complete native TCP tuple in either direction, without delaying ingestion."""
    flow = _native_flow(metadata, incoming)
    if flow is None:
        return None
    candidate_kind = "journal" if incoming == "kernel" else "kernel"
    tolerance = timedelta(seconds=3)
    candidates = store.list_correlation_candidates(
        classification="brute_force" if incoming == "kernel" else "unknown",
        observed_at=fingerprint.observed_at, window=tolerance,
    )
    if len(candidates) > 16:
        return None
    matches = []
    for profile in candidates:
        if str(flow[1]) not in profile.source_ips:
            continue
        incident = store.get_incident(profile.incident_id)
        if not incident or incident.status not in ACTIVE_INCIDENT_STATUSES:
            continue
        evidence = store.list_incident_alerts(profile.incident_id, limit=257)
        if len(evidence) > 256:
            return None

        def matches_flow(record):
            return (
                abs(record.observed_at - fingerprint.observed_at) <= tolerance
                and _native_flow(record.metadata, candidate_kind) == flow
            )

        if incoming == "journal":
            # A provisional network group may contain unrelated flows. Promote
            # only when every recorded observation can be attributed to this tuple.
            matched = evidence and all(matches_flow(record) for record in evidence)
        else:
            matched = any(matches_flow(record) for record in evidence)
        if not matched:
            continue
        result = evaluate_correlation(
            profile, fingerprint.model_copy(update={"classification": profile.classification}),
            window=tolerance,
        )
        result = result.model_copy(update={
            "matched": True, "reasons": ["native_ssh_listener_and_peer_tuple"],
        })
        matches.append((incident, profile, result))
    return matches[0] if len(matches) == 1 else None


def _matches_stream(store, incident_id, scope):
    first = store.list_incident_alerts(incident_id, limit=1)
    if not first:
        return False
    original_scope = wazuh_event_scope(first[0].metadata)
    if original_scope == scope:
        return True
    if (scope[0] != "ssh_authentication_failure" or not original_scope
            or original_scope[0] != "wazuh_network_observation"):
        return False
    # A promoted packet-first incident retains the original packet. Only its
    # first authentication record can establish the later stream identity.
    for record in store.list_incident_alerts(incident_id, limit=257):
        observed_scope = wazuh_event_scope(record.metadata)
        if observed_scope and observed_scope[0] == "ssh_authentication_failure":
            return observed_scope == scope
    return False


def _find_best_match(
    *,
    store: InvestigationStore,
    fingerprint: AlertCorrelationFingerprint,
    scope=None,
    unique=False,
    known_account=False,
    window: timedelta = DEFAULT_CORRELATION_WINDOW,
):
    candidates = (
        store.list_correlation_candidates(
            classification=(
                fingerprint.classification
            ),
            observed_at=(
                fingerprint.observed_at
            ),
            window=window,
        )
    )

    matches = []

    for profile in candidates:
        incident = store.get_incident(
            profile.incident_id
        )

        if incident is None:
            continue

        if (
            incident.status
            not in ACTIVE_INCIDENT_STATUSES
        ):
            continue

        result = evaluate_correlation(
            profile,
            fingerprint,
            window=window,
        )

        if scope is None:
            if not result.matched or result.reasons == ["source_ip"]:
                continue
        else:
            if not _matches_stream(store, profile.incident_id, scope):
                continue
            if not result.matched:
                # A local privilege stream can have no source IP or scored
                # account. Exact host, actor and operation scope supplies the link.
                if scope[0] != "wazuh_local_privilege" or not result.reasons or result.reasons[0] != "agent_id":
                    continue
                result = result.model_copy(update={
                    "matched": True, "reasons": [*result.reasons, "exact_local_privilege_scope"],
                })
        if known_account and (
            not fingerprint.target_user or fingerprint.target_user not in profile.target_users
        ):
            continue
        matches.append(
            (
                result.score,
                profile.last_seen,
                profile.incident_id,
                incident,
                profile,
                result,
            )
        )

    if not matches:
        return None
    if unique and len(matches) != 1:
        return _AMBIGUOUS

    matches.sort(
        key=lambda item: (
            -item[0],
            -item[1].timestamp(),
            item[2],
        )
    )

    return matches[0][3:]


def correlate_or_create_incident(
    *,
    alert: SecurityAlertInput,
    prediction: AttackPrediction,
    store: InvestigationStore,
    window: timedelta = DEFAULT_CORRELATION_WINDOW,
    original_event=None,
    require_scope=False,
    attach_only=False,
    match_classification=None,
) -> IncidentCorrelationDecision | None:
    existing = (
        _load_existing_decision(
            alert=alert,
            store=store,
        )
    )

    if existing is not None:
        return existing

    fingerprint = (
        build_alert_correlation_fingerprint(
            alert,
            classification=(
                match_classification or prediction.classification
            ),
        )
    )

    scope = wazuh_event_scope(alert.metadata)
    if scope is not None and scope[0] == "wazuh_network_observation":
        fingerprint = fingerprint.model_copy(update={"classification": "unknown"})
    best_match = None
    if scope is not None and scope[0] == "wazuh_network_observation":
        best_match = _find_native_ssh_packet_match(store, fingerprint, alert.metadata)
    if best_match is None:
        best_match = (
            _find_best_match(
                store=store, fingerprint=fingerprint, window=window, scope=scope,
                unique=require_scope or attach_only,
                known_account=attach_only and is_authentication_success(alert.metadata),
            )
            if scope is not None or not require_scope else None
        )

    if (
        best_match is None and not attach_only
        and scope is not None and scope[0] == "ssh_authentication_failure"
        and fingerprint.target_user
        and fingerprint.classification in {"unknown", "brute_force"}
    ):
        other_classification = "unknown" if fingerprint.classification == "brute_force" else "brute_force"
        best_match = _find_best_match(
            store=store, fingerprint=fingerprint.model_copy(update={"classification": other_classification}),
            window=window, scope=scope, unique=True, known_account=True,
        )

    if (best_match is None and not attach_only and fingerprint.classification == "brute_force"
            and scope is not None and scope[0] == "ssh_authentication_failure"):
        best_match = _find_native_ssh_packet_match(store, fingerprint, alert.metadata, incoming="journal")

    if best_match is not None and best_match is not _AMBIGUOUS:
        (
            incident,
            profile,
            match_result,
        ) = best_match

        promoted = profile.classification == "unknown" and fingerprint.classification == "brute_force"
        classification = fingerprint.classification if promoted else profile.classification
        updated_profile = update_correlation_profile(
            profile.model_copy(update={"classification": classification}),
            fingerprint.model_copy(update={"classification": classification}),
        )
        counter = getattr(store, "count_incident_evidence", None)
        if counter is not None:
            prior_count = profile.delivery_count
            if prior_count is None:
                prior_count = counter(incident.incident_id)
            updated_profile = updated_profile.model_copy(update={"delivery_count": prior_count + 1})
        matching_reasons = match_result.reasons
        if promoted:
            matching_reasons = [*matching_reasons, "provisional_ssh_classification_progressed"]

        updated_incident = (
            incident.model_copy(
                update={
                    "title": _build_incident_title(classification) if promoted else incident.title,
                    "updated_at": max(
                        incident.updated_at,
                        fingerprint.observed_at,
                    ),
                }
            )
        )

        incident_alert = (
            _build_incident_alert(
                incident_id=(
                    incident.incident_id
                ),
                alert=alert,
                prediction=prediction,
                original_event=original_event,
                observed_at=(
                    fingerprint.observed_at
                ),
            )
        )

        store.save_incident(
            updated_incident
        )

        store.save_correlation_profile(
            updated_profile
        )

        store.save_incident_alert(
            incident_alert
        )

        return IncidentCorrelationDecision(
            incident=updated_incident,
            alert=incident_alert,
            profile=updated_profile,
            created_new_incident=False,
            duplicate_alert=False,
            correlation_score=(
                match_result.score
            ),
            correlation_reasons=(
                matching_reasons
            ),
        )

    if attach_only:
        return None

    incident_id = _build_incident_id(
        alert.alert_id
    )

    incident = IncidentRecord(
        incident_id=incident_id,
        title=(
            "Network observations"
            if scope is not None and scope[0] == "wazuh_network_observation"
            else _build_incident_title(prediction.classification)
        ),
        status="open",
        created_at=(
            fingerprint.observed_at
        ),
        updated_at=(
            fingerprint.observed_at
        ),
    )

    profile = (
        build_initial_correlation_profile(
            incident_id=incident_id,
            fingerprint=fingerprint,
        )
    )

    incident_alert = (
        _build_incident_alert(
            incident_id=incident_id,
            alert=alert,
        prediction=prediction,
        original_event=original_event,
            observed_at=(
                fingerprint.observed_at
            ),
        )
    )

    if hasattr(store, "count_incident_evidence"):
        profile = profile.model_copy(update={"delivery_count": 1})

    store.save_incident(
        incident
    )

    store.save_correlation_profile(
        profile
    )

    store.save_incident_alert(
        incident_alert
    )

    return IncidentCorrelationDecision(
        incident=incident,
        alert=incident_alert,
        profile=profile,
        created_new_incident=True,
        duplicate_alert=False,
        correlation_score=0,
        correlation_reasons=[
            "new_incident",
        ],
    )