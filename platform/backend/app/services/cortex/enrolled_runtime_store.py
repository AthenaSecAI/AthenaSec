"""Persistent lifecycle for enrolled Cortex operations across backend restarts."""

from datetime import datetime, timezone

import psycopg
from psycopg.types.json import Jsonb

DDL = """
CREATE TABLE IF NOT EXISTS enrolled_endpoint_runs (
    action_id text PRIMARY KEY,
    incident_id text NOT NULL,
    phase text NOT NULL,
    payload jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS enrolled_endpoint_runs_pending
ON enrolled_endpoint_runs (phase, updated_at);
"""


class EnrolledRuntimeStore:
    def __init__(self, database_url):
        self.database_url = database_url

    def check(self):
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            db.execute("SELECT action_id, incident_id, phase, payload, updated_at FROM enrolled_endpoint_runs LIMIT 0")

    def create(self, action, phase, payload):
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            result = db.execute(
                "INSERT INTO enrolled_endpoint_runs (action_id,incident_id,phase,payload) "
                "VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                (action.proposed_action_id, action.incident_id, phase, Jsonb(payload)),
            )
            return result.rowcount == 1

    def move(self, action_id, previous, phase, *, expected_verify_nonce=None, **changes):
        query = ("UPDATE enrolled_endpoint_runs SET phase=%s, payload=payload || %s, updated_at=CURRENT_TIMESTAMP "
                 "WHERE action_id=%s AND phase=%s")
        params = (phase, Jsonb(changes), action_id, previous)
        if expected_verify_nonce is not None:
            query += " AND payload->>'verify_nonce'=%s"
            params = (*params, expected_verify_nonce)
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            return db.execute(query, params).rowcount == 1

    def retry_verification(self, action_id, phase, previous_nonce, *, nonce, issued):
        """Reserve one read-only retry without racing another worker or restoration."""
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            result = db.execute(
                "UPDATE enrolled_endpoint_runs SET payload=payload || %s, updated_at=CURRENT_TIMESTAMP "
                "WHERE action_id=%s AND phase=%s AND payload->>'verify_nonce'=%s "
                "AND COALESCE(payload->>'verify_retried','false')='false'",
                (Jsonb({"verify_nonce": nonce, "issued": issued, "verify_retried": True}),
                 action_id, phase, previous_nonce),
            )
            return result.rowcount == 1

    def batch(self, action_ids, *, incident_id=None):
        action_ids = list(action_ids)
        if not action_ids:
            return {}
        query = "SELECT action_id,phase,payload FROM enrolled_endpoint_runs WHERE action_id=ANY(%s)"
        params = (action_ids,)
        if incident_id is not None:
            query += " AND incident_id=%s"
            params = (*params, incident_id)
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            return {action_id: (phase, payload) for action_id, phase, payload in db.execute(query, params)}

    def read(self, action_id):
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            return db.execute(
                "SELECT phase,payload FROM enrolled_endpoint_runs WHERE action_id=%s",
                (action_id,),
            ).fetchone()

    def list_runs(self):
        """Read recorded enrolled response lifecycles."""
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            return db.execute(
                "SELECT action_id, incident_id, phase, payload, updated_at "
                "FROM enrolled_endpoint_runs "
                "ORDER BY updated_at DESC, action_id"
            ).fetchall()

    def pending(self):
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            return db.execute(
                "SELECT action_id,phase,payload FROM enrolled_endpoint_runs "
                "WHERE (phase IN ('sent','observing','restoring','restore_observing','credential_recovery','watchdog_observing') "
                "OR (phase='verified' AND payload ? 'deadline' "
                "AND (payload->>'deadline')::bigint <= EXTRACT(EPOCH FROM CURRENT_TIMESTAMP))) "
                "AND updated_at <= %s - interval '4 seconds' ORDER BY updated_at,action_id LIMIT 4",
                (datetime.now(timezone.utc),),
            ).fetchall()
