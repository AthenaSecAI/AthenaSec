"""Scoped policy initialization and fail-closed operational data reset."""

from contextlib import nullcontext
import ipaddress

from pydantic import ValidationError

from psycopg import sql
from psycopg.types.json import Jsonb

from app.schemas import ActionPolicyContent, ActionProtectedTarget, InvestigationResponse
from app.services.audit.operator_audit_store import PostgresOperatorAuditStore
from app.services.policy.action_catalogue import canonical_protected_target, validate_action_policy
from app.services.policy.action_policy_store import PostgresActionPolicyStore
from app.tools.wazuh_alert_parser import parse_wazuh_alert

# The order respects the production 0015 foreign-key graph.
# Response history is included in the verified full database archive before reset.
OPERATIONAL_TABLES = (
    "investigation_steps", "investigation_evidence", "incident_investigations",
    "incident_alerts", "incident_correlation_profiles", "case_actions",
    "case_timeline", "case_workflow", "incident_cases", "alert_workflow",
    "action_rollbacks", "action_verifications", "action_results",
    "containment_expiries", "cortex_reconciliations", "cortex_dispatches",
    "endpoint_verified_results", "endpoint_dispatch_attempts", "response_actions",
    "approval_requests", "incident_policy_decisions", "action_risk_assessments",
    "proposed_actions", "incident_risk_assessments", "investigations", "cases", "incidents",
)
RESET_LOCKS = (*OPERATIONAL_TABLES, "wazuh_delivery_receipts")
POLICY_SEED_EVENT = "clean_test_protections_initialized"


def protection_addresses(path):
    addresses = []
    for line in path.read_text().splitlines():
        text = line.strip()
        if text and not text.startswith("#"):
            network = ipaddress.ip_network(text, strict=True)
            addresses.append(canonical_protected_target(str(network)))
    if not addresses or None in addresses or len(set(addresses)) != len(addresses):
        raise ValueError("The protected-address list must contain unique valid IP addresses or CIDRs.")
    return addresses


def seed_protections(connection, dsn, addresses, actor):
    policy_store = PostgresActionPolicyStore(dsn, connect=lambda *_a, **_kw: nullcontext(connection))
    audit_store = PostgresOperatorAuditStore(dsn)
    policy = policy_store.get_current()
    if policy is None:
        raise ValueError("Publish the initial action policy before initializing these protections.")

    # A completed import stays completed. Later administrator edits remain authoritative.
    seeded = connection.execute(
        "SELECT 1 FROM operator_audit_events WHERE event_type=%s LIMIT 1", (POLICY_SEED_EVENT,),
    ).fetchone()
    if seeded:
        return policy.version, 0

    candidate = ActionPolicyContent.model_validate(policy.model_dump(include=set(ActionPolicyContent.model_fields)))
    entries = {canonical_protected_target(entry.value): entry for entry in candidate.never_block}
    changed = 0
    for address in addresses:
        entry = entries.get(address)
        if entry is None:
            candidate.never_block.append(ActionProtectedTarget(
                value=address, label="Administrator-managed protection", required=False, enabled=True,
            ))
            changed += 1
        elif not entry.enabled:
            entry.enabled = True
            changed += 1
    issues = validate_action_policy(candidate)
    if issues:
        raise ValueError("The merged action policy failed mandatory protection validation.")

    reason = "Initialize the approved administrator-managed Never Block entries."
    if changed:
        version = policy_store.append_version(
            base_version=policy.version, content=candidate, reason=reason,
            created_by=actor, connection=connection,
        ).version
    else:
        version = policy.version
    audit_store.append_event(
        actor_id=actor, actor_role="Administrator", category="policy", action="Initialize protections",
        target=f"action-policy-v{version}", result="Success", event_type=POLICY_SEED_EVENT,
        detail={"version": version, "entries_changed": changed}, connection=connection,
    )
    return version, changed


def reset_blockers(connection):
    checks = (
        (
            "unresolved endpoint dispatches",
            """SELECT count(*) FROM endpoint_dispatch_attempts a
               WHERE NOT EXISTS (
                   SELECT 1 FROM endpoint_verified_results v
                   JOIN proposed_actions p ON p.proposed_action_id=v.action_id
                   WHERE v.action_id=a.action_id AND v.agent_id=a.agent_id
                     AND v.cortex_job_id=a.cortex_job_id AND v.status='ENDPOINT_VERIFIED'
                     AND p.payload::jsonb->>'action_type'='kill_process'
               )""",
        ),
        ("unresolved containment expiries", "SELECT count(*) FROM containment_expiries WHERE status NOT IN ('COMPLETED','CANCELLED')"),
        (
            "response actions without verified closure",
            """SELECT count(*) FROM response_actions a
               WHERE a.status NOT IN ('blocked','completed') OR (a.status='completed' AND NOT EXISTS (
                   SELECT 1 FROM containment_expiries e
                   WHERE e.response_action_id=a.response_action_id AND e.status='COMPLETED'
               ) AND NOT EXISTS (
                   SELECT 1 FROM cortex_reconciliations c
                   WHERE c.response_action_id=a.response_action_id AND c.outcome='rollback_verified'
               ))""",
        ),
        ("pending approval requests", "SELECT count(*) FROM approval_requests WHERE status='PENDING'"),
        ("incomplete durable Wazuh receipts", "SELECT count(*) FROM wazuh_delivery_receipts WHERE completed_at IS NULL"),
    )
    counts = [(label, connection.execute(query).fetchone()[0]) for label, query in checks]
    return [f"{count} {label}" for label, count in counts if count]


def table_counts(connection):
    tables = connection.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    ).fetchall()
    return {
        table: connection.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier("public", table))).fetchone()[0]
        for (table,) in tables
    }


def validate_reset_schema(connection):
    revision = connection.execute("SELECT version_num FROM alembic_version").fetchall()
    if revision not in ([("0015",)], [("0016",)]):
        raise ValueError("The reset requires a reviewed schema revision.")
    tables = (
        ("incident_report_versions", *OPERATIONAL_TABLES) if revision == [("0016",)] else OPERATIONAL_TABLES
    )
    positions = {table: index for index, table in enumerate(tables)}
    edges = connection.execute("""
        SELECT child.relname, parent.relname, nc.nspname
        FROM pg_constraint fk
        JOIN pg_class child ON child.oid=fk.conrelid
        JOIN pg_namespace nc ON nc.oid=child.relnamespace
        JOIN pg_class parent ON parent.oid=fk.confrelid
        JOIN pg_namespace np ON np.oid=parent.relnamespace
        WHERE fk.contype='f' AND np.nspname='public'
        """).fetchall()
    for child, parent, schema in edges:
        if parent in positions and (schema != "public" or child not in positions or positions[child] >= positions[parent]):
            raise ValueError("An unreviewed foreign-key dependency prevents the operational reset.")
    return tables


def wazuh_responses_to_archive(connection):
    rows = connection.execute("""
        SELECT r.alert_id, r.original_event, to_jsonb(r)->'archived_response',
               i.payload::jsonb, a.incident_id, anchor.payload::jsonb
        FROM wazuh_delivery_receipts r
        LEFT JOIN investigations i ON i.alert_id = r.alert_id
        LEFT JOIN incident_alerts a ON a.alert_id = r.alert_id
        LEFT JOIN LATERAL (
            SELECT p.payload FROM incident_investigations h
            JOIN investigations p ON p.alert_id = h.primary_alert_id
            WHERE i.alert_id IS NULL AND h.incident_id = a.incident_id
              AND h.payload::jsonb->>'status' = 'complete'
              AND (h.payload::jsonb->>'updated_at')::timestamptz <= r.completed_at
            ORDER BY (h.payload::jsonb->>'started_at')::timestamptz DESC, h.investigation_id DESC LIMIT 1
        ) anchor ON true
        ORDER BY r.alert_id
    """).fetchall()
    responses = []
    for alert_id, original, archived, payload, incident_id, anchor in rows:
        if archived is not None:
            payload = archived
        try:
            if payload is None and anchor is not None:
                prior = InvestigationResponse.model_validate(anchor)
                original_alert = parse_wazuh_alert(original)
                if prior.incident_id != incident_id or original_alert.alert_id != alert_id:
                    raise ValueError("The correlated receipt does not match its stored incident.")
                response = prior.model_copy(update={
                    "alert_id": alert_id,
                    "alert_metadata": original_alert.metadata,
                    "original_wazuh_event": original,
                    "status": "correlated",
                    "execution_result": None,
                })
            else:
                response = InvestigationResponse.model_validate(payload)
        except (ValidationError, ValueError) as exc:
            raise ValueError("A durable Wazuh receipt lacks a reconstructible acknowledgement.") from exc
        if response.alert_id != alert_id or response.original_wazuh_event != original:
            raise ValueError("A durable Wazuh receipt does not match its investigation acknowledgement.")
        if archived is None:
            responses.append((Jsonb(response.model_dump(mode="json")), alert_id))
    return responses


def delete_operational_rows(connection, verified_counts):
    # The orchestrator holds these same locks while it takes and rehearses the backup.
    tables = validate_reset_schema(connection)
    if blockers := reset_blockers(connection):
        raise ValueError("; ".join(blockers))
    if table_counts(connection) != verified_counts:
        raise ValueError("The database changed after the backup was verified.")
    with connection.cursor() as cursor:
        cursor.executemany(
            "UPDATE wazuh_delivery_receipts SET archived_response = %s WHERE alert_id = %s",
            wazuh_responses_to_archive(connection),
        )
    for table in tables:
        connection.execute(sql.SQL("DELETE FROM {}").format(sql.Identifier("public", table)))
    actual = table_counts(connection)
    expected = {name: 0 if name in tables else count for name, count in verified_counts.items()}
    if actual != expected:
        raise RuntimeError("The post-reset table counts do not match the reviewed reset plan.")


def build_reset_manifest(connection):
    database, role, address, port = connection.execute(
        "SELECT current_database(), current_user, inet_server_addr()::text, inet_server_port()"
    ).fetchone()
    tables = validate_reset_schema(connection)
    counts = table_counts(connection)
    blockers = reset_blockers(connection)
    if not blockers:
        try:
            wazuh_responses_to_archive(connection)
        except ValueError as exc:
            blockers.append(str(exc))
    return {
        "database": database,
        "role": role,
        "server_address": address,
        "server_port": port,
        "revision": connection.execute("SELECT version_num FROM alembic_version").fetchone()[0],
        "remove": {table: counts[table] for table in tables},
        "preserve": {table: count for table, count in counts.items() if table not in tables},
        "receipt_rows_updated": "Retain original receipts and archive completed acknowledgements",
        "blockers": blockers,
    }
