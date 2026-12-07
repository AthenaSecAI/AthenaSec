"""PostgreSQL-backed, single-use endpoint dispatch journal.

Dispatch is not endpoint verification. This journal never records
successful execution without an independent reconciliation mechanism.
"""
from __future__ import annotations

from datetime import datetime, timezone

import psycopg

from app.services.cortex.endpoint_dispatch_journal import (
    ACTION_ID, AGENT_ID, IDENTITY, STATES,
)


class PostgresEndpointDispatchJournal:
    def __init__(self, database_url: str):
        if not database_url:
            raise ValueError("PostgreSQL URL required")
        self.database_url = database_url

        with psycopg.connect(database_url) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS endpoint_dispatch_attempts (
                    action_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    policy_decision_id TEXT NOT NULL,
                    approval_id TEXT,
                    status TEXT NOT NULL,
                    cortex_job_id TEXT,
                    updated_at TIMESTAMPTZ NOT NULL
                )
            """)

    def reserve(self, *, action_id, agent_id,
                policy_decision_id, approval_id):
        if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
            raise ValueError("Invalid action ID")
        if not isinstance(agent_id, str) or not AGENT_ID.fullmatch(agent_id) or agent_id == "000":
            raise ValueError("Invalid agent ID")
        if not isinstance(policy_decision_id, str) or not IDENTITY.fullmatch(policy_decision_id):
            raise ValueError("Invalid policy ID")
        if approval_id is not None and (
            not isinstance(approval_id, str)
            or not IDENTITY.fullmatch(approval_id)
        ):
            raise ValueError("Invalid approval ID")

        with psycopg.connect(self.database_url) as db:
            row = db.execute("""
                INSERT INTO endpoint_dispatch_attempts
                (action_id, agent_id, policy_decision_id,
                 approval_id, status, updated_at)
                VALUES (%s, %s, %s, %s, 'RESERVED_UNVERIFIED', %s)
                ON CONFLICT (action_id) DO NOTHING
                RETURNING action_id
            """, (
                action_id, agent_id, policy_decision_id,
                approval_id, datetime.now(timezone.utc),
            )).fetchone()
            return row is not None

    def record(self, *, action_id, status, cortex_job_id=None):
        if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
            raise ValueError("Invalid action ID")
        if status not in STATES:
            raise ValueError("Cannot record unverified execution as success")
        if cortex_job_id is not None and (
            not isinstance(cortex_job_id, str)
            or not IDENTITY.fullmatch(cortex_job_id)
        ):
            raise ValueError("Invalid Cortex job ID")

        with psycopg.connect(self.database_url) as db:
            result = db.execute("""
                UPDATE endpoint_dispatch_attempts
                SET status = %s, cortex_job_id = %s, updated_at = %s
                WHERE action_id = %s
                  AND status = 'RESERVED_UNVERIFIED'
            """, (
                status, cortex_job_id,
                datetime.now(timezone.utc), action_id,
            ))
            if result.rowcount != 1:
                raise PermissionError("Missing or finalized reservation")
