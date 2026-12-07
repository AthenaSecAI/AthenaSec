"""Postgres store. Saves records to PostgreSQL; used in the Docker / production setup."""

from contextlib import nullcontext

import psycopg

from app.services.storage.schema_bootstrap import postgres_schema_bootstrap_enabled
from app.schemas import (
    ActionExecutionResultRecord,
    ActionRiskAssessmentRecord,
    ActionRollbackRecord,
    ActionVerificationRecord,
    ApprovalRequestRecord,
    IncidentCaseRecord,
    IncidentPolicyDecisionRecord,
    IncidentRiskAssessmentRecord,
    ProposedActionRecord,
    RecordedEndpointEvidence,
    ResponseActionRecord,
)
from app.services.storage.incident_response_store.base import _validate_terminal_approval


class PostgresIncidentResponseStore:
    """Stores records in a PostgreSQL database."""

    # --- Setup -------------------------------------------------------------

    def __init__(self, database_url: str, *, connect=None):
        self.database_url = database_url

        if connect is None:
            connect = psycopg.connect

        self._connect = connect

        if postgres_schema_bootstrap_enabled():
            self._initialize_database()

    def _initialize_database(self):
        statements = [
            """
            CREATE TABLE IF NOT EXISTS incident_risk_assessments (
                risk_assessment_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                investigation_id TEXT NOT NULL,
                assessed_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS incident_cases (
                case_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                investigation_id TEXT,
                policy_decision_id TEXT,
                status TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS proposed_actions (
                proposed_action_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                investigation_id TEXT NOT NULL,
                proposed_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_risk_assessments (
                action_risk_id TEXT PRIMARY KEY,
                proposed_action_id TEXT NOT NULL,
                assessed_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS incident_policy_decisions (
                decision_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                proposed_action_id TEXT NOT NULL,
                outcome TEXT NOT NULL,
                decided_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS approval_requests (
                approval_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                proposed_action_id TEXT NOT NULL,
                policy_decision_id TEXT NOT NULL,
                action_fingerprint TEXT NOT NULL,
                status TEXT NOT NULL,
                requested_at TIMESTAMPTZ NOT NULL,
                expires_at TIMESTAMPTZ,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS response_actions (
                response_action_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                proposed_action_id TEXT NOT NULL,
                approval_id TEXT,
                status TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_results (
                action_result_id TEXT PRIMARY KEY,
                response_action_id TEXT NOT NULL,
                status TEXT NOT NULL,
                recorded_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_verifications (
                verification_id TEXT PRIMARY KEY,
                response_action_id TEXT NOT NULL,
                proposed_action_id TEXT NOT NULL,
                status TEXT NOT NULL,
                verified_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_rollbacks (
                rollback_id TEXT PRIMARY KEY,
                response_action_id TEXT NOT NULL,
                proposed_action_id TEXT NOT NULL,
                verification_id TEXT NOT NULL,
                status TEXT NOT NULL,
                recorded_at TIMESTAMPTZ NOT NULL,
                payload TEXT NOT NULL
            )
            """,
        ]

        with self._connect(self.database_url) as connection:
            for statement in statements:
                connection.execute(statement)

    # --- Shared save / load helpers ----------------------------------------

    def _save(
        self,
        *,
        table,
        id_column,
        id_value,
        columns,
        values,
        payload,
        on_conflict_where=None,
        connection=None,
    ):
        column_names = ", ".join([id_column, *columns, "payload"])

        placeholders = ", ".join("%s" for _ in range(len(columns) + 2))

        updates = ", ".join(
            (f"{column} = EXCLUDED.{column}" for column in [*columns, "payload"])
        )

        sql = (
            f"INSERT INTO {table} "
            f"({column_names}) "
            f"VALUES ({placeholders}) "
            f"ON CONFLICT ({id_column}) "
            f"DO UPDATE SET {updates}"
        )

        if on_conflict_where is not None:
            sql += " WHERE " + on_conflict_where

        with (nullcontext(connection) if connection is not None else self._connect(self.database_url)) as connection:
            connection.execute(sql, (id_value, *values, payload))

    def _get(self, *, table, id_column, id_value, model):
        with self._connect(self.database_url) as connection:
            row = connection.execute(
                (f"SELECT payload FROM {table} WHERE {id_column} = %s"), (id_value,)
            ).fetchone()

        if row is None:
            return None

        return model.model_validate_json(row[0])

    # --- Incident risk assessments -----------------------------------------

    def save_incident_risk(self, record):
        self._save(
            table="incident_risk_assessments",
            id_column="risk_assessment_id",
            id_value=record.risk_assessment_id,
            columns=["incident_id", "investigation_id", "assessed_at"],
            values=[record.incident_id, record.investigation_id, record.assessed_at],
            payload=record.model_dump_json(),
        )
        return record

    def get_incident_risk(self, record_id):
        return self._get(
            table="incident_risk_assessments",
            id_column="risk_assessment_id",
            id_value=record_id,
            model=IncidentRiskAssessmentRecord,
        )

    # --- Proposed actions --------------------------------------------------

    def save_proposed_action(self, record):
        self._save(
            table="proposed_actions",
            id_column="proposed_action_id",
            id_value=record.proposed_action_id,
            columns=["incident_id", "investigation_id", "proposed_at"],
            values=[record.incident_id, record.investigation_id, record.proposed_at],
            payload=record.model_dump_json(),
        )
        return record

    def get_proposed_action(self, record_id):
        return self._get(
            table="proposed_actions",
            id_column="proposed_action_id",
            id_value=record_id,
            model=ProposedActionRecord,
        )

    # --- Action risk assessments -------------------------------------------

    def save_action_risk(self, record):
        self._save(
            table="action_risk_assessments",
            id_column="action_risk_id",
            id_value=record.action_risk_id,
            columns=["proposed_action_id", "assessed_at"],
            values=[record.proposed_action_id, record.assessed_at],
            payload=record.model_dump_json(),
        )
        return record

    def get_action_risk(self, record_id):
        return self._get(
            table="action_risk_assessments",
            id_column="action_risk_id",
            id_value=record_id,
            model=ActionRiskAssessmentRecord,
        )

    # --- Policy decisions --------------------------------------------------

    def _write_policy_decision(self, record, connection=None, *, preserve=False):
        self._save(
            table="incident_policy_decisions",
            id_column="decision_id",
            id_value=record.decision_id,
            columns=["incident_id", "proposed_action_id", "outcome", "decided_at"],
            values=[
                record.incident_id,
                record.proposed_action_id,
                record.outcome,
                record.decided_at,
            ],
            payload=record.model_dump_json(),
            connection=connection,
            on_conflict_where="FALSE" if preserve else None,
        )
        return record

    def save_policy_decision(self, record):
        return self._write_policy_decision(record)

    def schedule_automatic_block(self, decision, response):
        with self._connect(self.database_url) as connection:
            self._write_policy_decision(decision, connection, preserve=True)
            connection.execute("""
                INSERT INTO response_actions
                    (response_action_id, incident_id, proposed_action_id, status, created_at, payload)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (response_action_id) DO NOTHING
            """, (response.response_action_id, response.incident_id, response.proposed_action_id,
                  response.status, response.created_at, response.model_dump_json()))

    def containment_history(self, *, incident_id, proposed_action_id):
        """Read response and live approval state while the caller holds the target lock."""
        with self._connect(self.database_url) as connection:
            return connection.execute("""
                SELECT p.payload::jsonb->>'target', r.response_action_id, r.status, r.created_at,
                       j.job_id IS NOT NULL, e.status,
                       EXISTS (
                           SELECT 1 FROM approval_requests a
                           WHERE a.proposed_action_id = p.proposed_action_id
                           AND a.status IN ('PENDING', 'APPROVED')
                           AND (a.expires_at IS NULL OR a.expires_at > CURRENT_TIMESTAMP)
                       )
                FROM proposed_actions p
                LEFT JOIN response_actions r USING (proposed_action_id)
                LEFT JOIN cortex_dispatches j USING (response_action_id)
                LEFT JOIN containment_expiries e USING (response_action_id)
                WHERE p.incident_id = %s AND p.proposed_action_id <> %s
                  AND p.payload::jsonb->>'action_type' = 'block_ip'
            """, (incident_id, proposed_action_id)).fetchall()

    def planned_automatic_blocks(self, *, limit=4, after=None):
        boundary = "AND (created_at, response_action_id) > (%s, %s)" if after else ""
        parameters = (*after, limit) if after else (limit,)
        with self._connect(self.database_url) as connection:
            rows = connection.execute(f"""
                SELECT payload FROM response_actions
                WHERE status = 'planned' AND payload::jsonb->>'scheduling_decision_id' IS NOT NULL
                {boundary}
                ORDER BY created_at, response_action_id LIMIT %s
            """, parameters).fetchall()
        return [ResponseActionRecord.model_validate_json(row[0]) for row in rows]

    def transition_automatic_block(self, previous, replacement):
        with self._connect(self.database_url) as connection:
            return connection.execute("""
                UPDATE response_actions SET status = %s, payload = %s, created_at = %s
                WHERE response_action_id = %s AND status = 'planned' AND approval_id IS NULL
                  AND proposed_action_id = %s AND incident_id = %s
                  AND payload::jsonb->>'scheduling_decision_id' = %s
            """, (replacement.status, replacement.model_dump_json(), replacement.created_at, previous.response_action_id,
                  previous.proposed_action_id, previous.incident_id, previous.scheduling_decision_id)).rowcount == 1

    def get_policy_decision(self, record_id):
        return self._get(
            table="incident_policy_decisions",
            id_column="decision_id",
            id_value=record_id,
            model=IncidentPolicyDecisionRecord,
        )

    # --- Approval requests -------------------------------------------------

    def save_approval_request(self, record):
        self._save(
            table="approval_requests",
            id_column="approval_id",
            id_value=record.approval_id,
            columns=[
                "incident_id",
                "proposed_action_id",
                "policy_decision_id",
                "action_fingerprint",
                "status",
                "requested_at",
                "expires_at",
            ],
            values=[
                record.incident_id,
                record.proposed_action_id,
                record.policy_decision_id,
                record.action_fingerprint,
                record.status,
                record.requested_at,
                record.expires_at,
            ],
            payload=record.model_dump_json(),
            on_conflict_where=(
                "approval_requests.status = 'PENDING' "
                "AND EXCLUDED.status <> 'PENDING' "
                "AND approval_requests.action_fingerprint = EXCLUDED.action_fingerprint "
                "AND approval_requests.proposed_action_id = EXCLUDED.proposed_action_id "
                "AND approval_requests.policy_decision_id = EXCLUDED.policy_decision_id"
            ),
        )
        return self.get_approval_request(record.approval_id)

    def get_approval_request(self, record_id):
        return self._get(
            table="approval_requests",
            id_column="approval_id",
            id_value=record_id,
            model=ApprovalRequestRecord,
        )

    def transition_pending_approval(self, record):
        _validate_terminal_approval(record)
        sql = (
            "UPDATE approval_requests SET status = %s, payload = %s "
            "WHERE approval_id = %s AND status = 'PENDING' "
            "AND action_fingerprint = %s "
            "AND proposed_action_id = %s "
            "AND policy_decision_id = %s "
            "AND incident_id = %s"
        )
        args = [
            record.status,
            record.model_dump_json(),
            record.approval_id,
            record.action_fingerprint,
            record.proposed_action_id,
            record.policy_decision_id,
            record.incident_id,
        ]
        if record.status == "APPROVED":
            sql += " AND (expires_at IS NULL OR expires_at > %s)"
            args.append(record.decided_at)
        with self._connect(self.database_url) as connection:
            result = connection.execute(sql, tuple(args))
            return result.rowcount == 1

    def list_approval_requests(self, status=None):
        with self._connect(self.database_url) as connection:
            if status is None:
                rows = connection.execute(
                    """
                    SELECT payload
                    FROM approval_requests
                    ORDER BY requested_at DESC, approval_id DESC
                    """
                ).fetchall()

            else:
                rows = connection.execute(
                    """
                    SELECT payload
                    FROM approval_requests
                    WHERE status = %s
                    ORDER BY requested_at DESC, approval_id DESC
                    """,
                    (status,),
                ).fetchall()

        return [ApprovalRequestRecord.model_validate_json(row[0]) for row in rows]

    # --- Response actions --------------------------------------------------

    def save_response_action(self, record):
        self._save(
            table="response_actions",
            id_column="response_action_id",
            id_value=record.response_action_id,
            columns=[
                "incident_id",
                "proposed_action_id",
                "approval_id",
                "status",
                "created_at",
            ],
            values=[
                record.incident_id,
                record.proposed_action_id,
                record.approval_id,
                record.status,
                record.created_at,
            ],
            payload=record.model_dump_json(),
        )
        return record

    def get_response_action(self, record_id):
        return self._get(
            table="response_actions",
            id_column="response_action_id",
            id_value=record_id,
            model=ResponseActionRecord,
        )

    # --- Action results ----------------------------------------------------

    def save_action_result(self, record):
        self._save(
            table="action_results",
            id_column="action_result_id",
            id_value=record.action_result_id,
            columns=["response_action_id", "status", "recorded_at"],
            values=[record.response_action_id, record.status, record.recorded_at],
            payload=record.model_dump_json(),
        )
        return record

    def get_action_result(self, record_id):
        return self._get(
            table="action_results",
            id_column="action_result_id",
            id_value=record_id,
            model=ActionExecutionResultRecord,
        )

    # --- Action verifications ----------------------------------------------

    def save_action_verification(self, record):
        self._save(
            table="action_verifications",
            id_column="verification_id",
            id_value=(record.verification_id),
            columns=[
                "response_action_id",
                "proposed_action_id",
                "status",
                "verified_at",
            ],
            values=[
                record.response_action_id,
                record.proposed_action_id,
                record.status,
                record.verified_at,
            ],
            payload=record.model_dump_json(),
        )

        return record

    def get_action_verification(self, record_id):
        return self._get(
            table="action_verifications",
            id_column="verification_id",
            id_value=record_id,
            model=ActionVerificationRecord,
        )

    # --- Action rollbacks --------------------------------------------------

    def save_action_rollback(self, record):
        self._save(
            table="action_rollbacks",
            id_column="rollback_id",
            id_value=record.rollback_id,
            columns=[
                "response_action_id",
                "proposed_action_id",
                "verification_id",
                "status",
                "recorded_at",
            ],
            values=[
                record.response_action_id,
                record.proposed_action_id,
                record.verification_id,
                record.status,
                record.recorded_at,
            ],
            payload=record.model_dump_json(),
        )

        return record

    def get_action_rollback(self, record_id):
        return self._get(
            table="action_rollbacks",
            id_column="rollback_id",
            id_value=record_id,
            model=ActionRollbackRecord,
        )

    # --- Incident cases ----------------------------------------------------

    # --- Response history, newest first ------------------------------------

    def has_unresolved_cortex_dispatch(self, *, target, response_action_id):
        from ipaddress import ip_network

        network = ip_network(target)
        if "/" in target:
            targets = [target, *(str(address) for address in network)]
        else:
            prefix_length = 28 if network.version == 4 else 124
            targets = [target, str(network.supernet(new_prefix=prefix_length))]
        with self._connect(self.database_url, connect_timeout=3) as connection:
            return connection.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM response_actions a
                    JOIN proposed_actions p USING (proposed_action_id)
                    LEFT JOIN containment_expiries e USING (response_action_id)
                    LEFT JOIN cortex_dispatches d USING (response_action_id)
                    LEFT JOIN cortex_reconciliations c USING (response_action_id)
                    WHERE a.response_action_id <> %s
                      AND e.response_action_id IS NULL
                      AND p.payload::jsonb->>'action_type' = 'block_ip'
                      AND p.payload::jsonb->>'target' = ANY(%s)
                      AND (a.status IN ('started', 'completed') OR d.response_action_id IS NOT NULL)
                      AND (a.status <> 'failed' OR c.outcome IS DISTINCT FROM 'launch_failed_absent')
                )
                """,
                (response_action_id, targets),
            ).fetchone()[0]

    def record_native_launch_failure_resolution(self, action, dispatch, audit):
        """Atomically retain the evidence and release only the exact failed job's overlap hold."""
        with self._connect(self.database_url, connect_timeout=3) as connection:
            result = connection.execute(
                """
                UPDATE cortex_reconciliations c SET outcome = 'launch_failed_absent',
                    recorded_at = %s
                FROM response_actions a JOIN cortex_dispatches d USING (response_action_id)
                WHERE c.response_action_id = a.response_action_id AND c.outcome = 'unknown'
                    AND a.response_action_id = %s AND a.proposed_action_id = %s
                    AND a.incident_id = %s AND a.status = 'failed'
                    AND d.responder_id = %s AND d.job_id = %s
                    AND NOT EXISTS (SELECT 1 FROM containment_expiries e
                                    WHERE e.response_action_id = a.response_action_id)
                """,
                (audit.timestamp, action.response_action_id, action.proposed_action_id,
                 action.incident_id, *dispatch),
            )
            if result.rowcount != 1:
                raise RuntimeError("The exact unresolved Cortex job changed or acquired a recovery obligation.")
            connection.execute(
                """
                INSERT INTO incident_audit_events
                    (audit_id, incident_id, event_type, entity_type, entity_id, timestamp, payload)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (audit.audit_id, audit.incident_id, audit.event_type, audit.entity_type,
                 audit.entity_id, audit.timestamp, audit.model_dump_json()),
            )

    def cortex_recovery_candidates(self, *, before, limit):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            rows = connection.execute(
                """
                SELECT a.payload FROM response_actions a
                JOIN proposed_actions p ON a.proposed_action_id = p.proposed_action_id
                LEFT JOIN containment_expiries e ON a.response_action_id = e.response_action_id
                LEFT JOIN cortex_dispatches d ON a.response_action_id = d.response_action_id
                LEFT JOIN cortex_reconciliations c ON a.response_action_id = c.response_action_id
                WHERE (c.response_action_id IS NULL OR c.outcome IN ('dispatch_pending', 'rollback_pending', 'verified_expiry_recorded'))
                  AND a.created_at < %s
                  AND p.payload::jsonb->>'action_type' = 'block_ip'
                  AND (
                    ((a.status IN ('started', 'completed') OR d.response_action_id IS NOT NULL)
                      AND e.response_action_id IS NULL)
                    OR (a.status = 'completed' AND (
                        e.status = 'FAILED' OR (e.status = 'CLAIMED'
                          AND (e.payload::jsonb->>'lease_expires_at')::timestamptz < CURRENT_TIMESTAMP)
                    ))
                  )
                ORDER BY CASE WHEN c.outcome IN ('dispatch_pending', 'rollback_pending') THEN c.recorded_at ELSE a.created_at END,
                         a.response_action_id LIMIT %s
                """,
                (before, limit),
            ).fetchall()
        return [ResponseActionRecord.model_validate_json(row[0]) for row in rows]

    def record_cortex_dispatch(self, action_id, responder_id, job_id):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            connection.execute(
                """INSERT INTO cortex_dispatches (response_action_id, responder_id, job_id)
                VALUES (%s, %s, %s) ON CONFLICT (response_action_id) DO NOTHING""",
                (action_id, responder_id, job_id),
            )

    def get_cortex_dispatch(self, action_id):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            return connection.execute(
                "SELECT responder_id, job_id FROM cortex_dispatches WHERE response_action_id = %s",
                (action_id,),
            ).fetchone()

    def count_unknown_cortex_reconciliations(self):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            return connection.execute(
                "SELECT count(*) FROM cortex_reconciliations WHERE outcome = 'unknown'"
            ).fetchone()[0]

    def list_cortex_recovery_outcomes(self, *, incident_id=None):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            return dict(connection.execute(
                "SELECT response_action_id, outcome FROM cortex_reconciliations"
                + (" WHERE response_action_id IN (SELECT response_action_id FROM response_actions WHERE incident_id = %s)"
                   if incident_id is not None else ""),
                (incident_id,) if incident_id is not None else (),
            ).fetchall())

    def cortex_recovery_outcome(self, action_id):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            row = connection.execute(
                "SELECT outcome FROM cortex_reconciliations WHERE response_action_id = %s",
                (action_id,),
            ).fetchone()
        return row[0] if row else None

    def record_cortex_recovery(self, action_id, outcome):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            connection.execute(
                """INSERT INTO cortex_reconciliations (response_action_id, outcome)
                VALUES (%s, %s) ON CONFLICT (response_action_id) DO UPDATE
                SET outcome = EXCLUDED.outcome, recorded_at = CURRENT_TIMESTAMP
                WHERE cortex_reconciliations.outcome IN ('dispatch_pending', 'rollback_pending')
                   OR (cortex_reconciliations.outcome = 'verified_expiry_recorded'
                       AND EXCLUDED.outcome <> 'dispatch_pending')""",
                (action_id, outcome),
            )

    def list_recorded_endpoint_evidence(self, *, incident_id=None):
        """Read legacy dispatch and verification provenance for recorded responses."""
        try:
            with self._connect(self.database_url, connect_timeout=3) as connection:
                rows = connection.execute(
                    """
                    SELECT r.response_action_id, d.policy_decision_id, d.status,
                           d.agent_id, d.cortex_job_id, v.verified_at, v.evidence_sha256
                    FROM response_actions r
                    JOIN endpoint_dispatch_attempts d ON d.action_id = r.proposed_action_id
                          AND d.approval_id IS NOT DISTINCT FROM r.approval_id
                    LEFT JOIN endpoint_verified_results v ON v.action_id = d.action_id
                          AND v.agent_id = d.agent_id AND v.cortex_job_id = d.cortex_job_id
                          AND d.status = 'DISPATCHED_UNVERIFIED'
                          AND v.status = 'ENDPOINT_VERIFIED'
                          AND v.evidence_sha256 ~ '^[a-f0-9]{64}$'
                    """ + (" WHERE r.incident_id = %s" if incident_id is not None else ""),
                    (incident_id,) if incident_id is not None else (),
                ).fetchall()
        except psycopg.errors.UndefinedTable:
            # Installations without the optional endpoint journal still have native responses.
            return {}
        return {
            action_id: (decision_id, RecordedEndpointEvidence(
                dispatch_status=status, agent_id=agent_id, cortex_job_id=job_id,
                verified_at=verified_at, evidence_sha256=digest,
            ))
            for action_id, decision_id, status, agent_id, job_id, verified_at, digest in rows
        }

    def list_response_actions(self, *, incident_id=None):
        with self._connect(self.database_url) as connection:
            rows = connection.execute(
                "SELECT payload FROM response_actions"
                + (" WHERE incident_id = %s" if incident_id is not None else "")
                + " ORDER BY created_at DESC, response_action_id DESC",
                (incident_id,) if incident_id is not None else ()
            ).fetchall()

        return [ResponseActionRecord.model_validate_json(row[0]) for row in rows]

    def list_action_results(self, *, incident_id=None):
        with self._connect(self.database_url) as connection:
            rows = connection.execute(
                "SELECT payload FROM action_results"
                + (" WHERE response_action_id IN (SELECT response_action_id FROM response_actions WHERE incident_id = %s)" if incident_id is not None else "")
                + " ORDER BY recorded_at DESC, action_result_id DESC",
                (incident_id,) if incident_id is not None else ()
            ).fetchall()

        return [ActionExecutionResultRecord.model_validate_json(row[0]) for row in rows]

    def list_action_verifications(self, *, incident_id=None):
        with self._connect(self.database_url) as connection:
            rows = connection.execute(
                "SELECT payload FROM action_verifications"
                + (" WHERE response_action_id IN (SELECT response_action_id FROM response_actions WHERE incident_id = %s)" if incident_id is not None else "")
                + " ORDER BY verified_at DESC, verification_id DESC",
                (incident_id,) if incident_id is not None else ()
            ).fetchall()

        return [ActionVerificationRecord.model_validate_json(row[0]) for row in rows]

    def list_action_rollbacks(self, *, incident_id=None):
        with self._connect(self.database_url) as connection:
            rows = connection.execute(
                "SELECT payload FROM action_rollbacks"
                + (" WHERE response_action_id IN (SELECT response_action_id FROM response_actions WHERE incident_id = %s)" if incident_id is not None else "")
                + " ORDER BY recorded_at DESC, rollback_id DESC",
                (incident_id,) if incident_id is not None else ()
            ).fetchall()

        return [ActionRollbackRecord.model_validate_json(row[0]) for row in rows]

    def save_incident_case(self, record, *, connection=None):
        self._save(
            table="incident_cases",
            id_column="case_id",
            id_value=record.case_id,
            columns=[
                "incident_id",
                "investigation_id",
                "policy_decision_id",
                "status",
                "created_at",
                "updated_at",
            ],
            values=[
                record.incident_id,
                record.investigation_id,
                record.policy_decision_id,
                record.status,
                record.created_at,
                record.updated_at,
            ],
            payload=record.model_dump_json(),
            connection=connection,
        )

        return record

    def ensure_incident_case(self, record):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            connection.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))",
                ("athenasec-incident-case", record.incident_id),
            )
            row = connection.execute(
                """
                SELECT payload FROM incident_cases WHERE incident_id = %s
                ORDER BY created_at ASC, case_id ASC LIMIT 1
                """,
                (record.incident_id,),
            ).fetchone()
            if row:
                return IncidentCaseRecord.model_validate_json(row[0])
            return self.save_incident_case(record, connection=connection)

    def get_incident_case(self, case_id):
        return self._get(
            table="incident_cases",
            id_column="case_id",
            id_value=case_id,
            model=IncidentCaseRecord,
        )

    def case_status_connection(self):
        return self._connect(self.database_url, connect_timeout=3)

    def lock_incident_case(self, case_id, *, connection):
        row = connection.execute(
            "SELECT payload FROM incident_cases WHERE case_id = %s FOR UPDATE",
            (case_id,),
        ).fetchone()
        return IncidentCaseRecord.model_validate_json(row[0]) if row else None

    def list_incident_cases(self, incident_id):
        with self._connect(self.database_url) as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM incident_cases
                WHERE incident_id = %s
                ORDER BY created_at ASC, case_id ASC
                """,
                (incident_id,),
            ).fetchall()

        return [IncidentCaseRecord.model_validate_json(row[0]) for row in rows]

    def list_all_incident_cases(self):
        with self._connect(self.database_url) as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM incident_cases
                ORDER BY created_at DESC, case_id DESC
                """
            ).fetchall()

        return [IncidentCaseRecord.model_validate_json(row[0]) for row in rows]
