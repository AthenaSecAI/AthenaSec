"""Durable single-use Cortex endpoint dispatch journal (backend only).

A reservation is committed before network dispatch. Crashes or unknown network
outcomes permanently block automatic replay until an authorized reconciliation.
"""
from __future__ import annotations

import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")
AGENT_ID = re.compile(r"^[0-9]{3,8}$")
IDENTITY = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
STATES = frozenset({"DISPATCHED_UNVERIFIED", "DISPATCH_UNKNOWN_REQUIRES_RECONCILIATION"})


class SqliteEndpointDispatchJournal:
    """SQLite implementation of the one-shot reserve/record contract.

    For production PostgreSQL, implement the same contract using the shared
    transaction manager; this isolated SQLite journal is for a single-host
    lab and must not be advertised as a distributed deployment journal.
    """

    def __init__(self, path: str):
        self.path = Path(path)
        if not self.path.is_absolute() or not self.path.parent.is_dir():
            raise ValueError("Existing absolute journal directory required")
        self._lock = threading.Lock()
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS endpoint_dispatch_attempts (
                    action_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    policy_decision_id TEXT NOT NULL,
                    approval_id TEXT,
                    status TEXT NOT NULL,
                    cortex_job_id TEXT,
                    updated_at TEXT NOT NULL
                )
            """)

    def _connect(self):
        db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def reserve(self, *, action_id: str, agent_id: str,
                policy_decision_id: str, approval_id: str | None):
        if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
            raise ValueError("Invalid action ID")
        if not isinstance(agent_id, str) or not AGENT_ID.fullmatch(agent_id) or agent_id == "000":
            raise ValueError("Invalid agent ID")
        if not isinstance(policy_decision_id, str) or not IDENTITY.fullmatch(policy_decision_id):
            raise ValueError("Invalid policy identity")
        if approval_id is not None and (not isinstance(approval_id, str) or not IDENTITY.fullmatch(approval_id)):
            raise ValueError("Invalid approval ID")
        with self._lock, self._connect() as db:
            try:
                db.execute("""INSERT INTO endpoint_dispatch_attempts
                    (action_id, agent_id, policy_decision_id, approval_id, status, updated_at)
                    VALUES (?, ?, ?, ?, 'RESERVED_UNVERIFIED', ?)""",
                    (action_id, agent_id, policy_decision_id, approval_id,
                     datetime.now(timezone.utc).isoformat()))
            except sqlite3.IntegrityError:
                return False
        return True

    def record(self, *, action_id: str, status: str,
               cortex_job_id: str | None = None):
        if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
            raise ValueError("Invalid action ID")
        if status not in STATES:
            raise ValueError("Journal cannot record endpoint execution success")
        if cortex_job_id is not None and (not isinstance(cortex_job_id, str) or not IDENTITY.fullmatch(cortex_job_id)):
            raise ValueError("Invalid Cortex job ID")
        with self._lock, self._connect() as db:
            cursor = db.execute("""UPDATE endpoint_dispatch_attempts
                SET status=?, cortex_job_id=?, updated_at=?
                WHERE action_id=? AND status='RESERVED_UNVERIFIED'""",
                (status, cortex_job_id, datetime.now(timezone.utc).isoformat(), action_id))
            if cursor.rowcount != 1:
                raise PermissionError("Missing or already finalized reservation")
