"""Fail-closed PostgreSQL reconciliation of independently verified endpoint receipts."""

from datetime import datetime, timezone
import psycopg


class EndpointVerificationReconciler:
    def __init__(self, database_url):
        self.database_url = database_url
        with psycopg.connect(database_url) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS endpoint_verified_results (
                    action_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    cortex_job_id TEXT NOT NULL,
                    status TEXT NOT NULL
                        CHECK (status = 'ENDPOINT_VERIFIED'),
                    evidence_sha256 TEXT NOT NULL,
                    verified_at TIMESTAMPTZ NOT NULL
                )
            """)

    def record_verified(
        self, *,
        action_id, agent_id, evidence_sha256,
        independently_verified,
    ):
        # Caller assertions cannot prove endpoint execution.
        # Read endpoint evidence independently before any DB update.
        if independently_verified is not True:
            raise PermissionError(
                "Independent endpoint verification required"
            )
        from app.services.cortex.endpoint_evidence_collector import (
            collect_endpoint_evidence,
        )
        verified_digest = collect_endpoint_evidence(action_id)
        if evidence_sha256 != verified_digest:
            raise PermissionError("Endpoint evidence digest mismatch")

        import re
        if (
            not re.fullmatch(r"PACT-[A-Za-z0-9-]{1,100}", action_id)
            or not re.fullmatch(r"[a-f0-9]{64}", evidence_sha256)
            or agent_id != "001"
        ):
            raise PermissionError("Invalid verification identity")

        return self._store_result(action_id=action_id, agent_id=agent_id, evidence_sha256=evidence_sha256)

    def record_enrolled_process_verified(
        self, *, action_id, agent_id, asset_id, investigation_id, execution, observation, key,
        execution_sensor, observation_sensor, execution_nonce, observation_nonce,
    ):
        """Store success only after a separately authenticated after-state observation."""
        import hashlib

        from app.services.cortex.endpoint_authorization import canonical
        from app.services.cortex.enrolled_process_evidence import authenticate_process_evidence

        if execution_nonce == observation_nonce:
            raise PermissionError("Execution and verification require distinct operations")
        common = dict(key=key, agent_id=agent_id, asset_id=asset_id, action_id=action_id,
                      investigation_id=investigation_id)
        dispatch = authenticate_process_evidence(
            execution, operation="kill_process", request_nonce=execution_nonce, metadata=execution_sensor, **common,
        )
        verified = authenticate_process_evidence(
            observation, operation="verify_kill_process", request_nonce=observation_nonce,
            metadata=observation_sensor, **common,
        )
        if (verified["execution_receipt"] != dispatch["status"]
                or verified["reported_at"] < dispatch["reported_at"]
                or verified["status"] not in {"ABSENT", "EXITED", "PID_REUSED"}):
            raise PermissionError("Independent evidence does not establish prior process termination")
        digest = hashlib.sha256(canonical({"execution": execution, "verification": observation})).hexdigest()
        return self._store_result(action_id=action_id, agent_id=agent_id, evidence_sha256=digest)

    def _store_result(self, *, action_id, agent_id, evidence_sha256):
        with psycopg.connect(self.database_url) as db:
            row = db.execute("""
                SELECT agent_id, cortex_job_id, status
                FROM endpoint_dispatch_attempts
                WHERE action_id = %s
                FOR UPDATE
            """, (action_id,)).fetchone()

            if (
                row is None
                or row[0] != agent_id
                or not row[1]
                or row[2] != "DISPATCHED_UNVERIFIED"
            ):
                raise PermissionError(
                    "No matching dispatched action"
                )

            result = db.execute("""
                INSERT INTO endpoint_verified_results
                (action_id, agent_id, cortex_job_id,
                 status, evidence_sha256, verified_at)
                VALUES (%s, %s, %s, 'ENDPOINT_VERIFIED', %s, %s)
                ON CONFLICT (action_id) DO NOTHING
                RETURNING action_id
            """, (
                action_id, agent_id, row[1],
                evidence_sha256, datetime.now(timezone.utc),
            )).fetchone()

            if result is None:
                raise PermissionError("Verification already recorded")

            return result[0]
