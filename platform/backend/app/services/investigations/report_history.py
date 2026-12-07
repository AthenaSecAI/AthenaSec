import hashlib
import json
from datetime import datetime, timezone
from threading import Lock

from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel


class ReportVersion(BaseModel):
    version: int
    captured_at: datetime
    captured_by: str
    content_sha256: str


class ReportSnapshot(ReportVersion):
    report: dict


REPORT_HISTORY_SQL = """
CREATE TABLE IF NOT EXISTS incident_report_versions (
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version > 0),
    payload TEXT NOT NULL,
    PRIMARY KEY (incident_id, version)
)
"""


def new_snapshot(latest, actor, build):
    report = jsonable_encoder(build())
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    if latest is not None and latest.content_sha256 == digest:
        return latest
    return ReportSnapshot(
        version=latest.version + 1 if latest else 1,
        captured_at=datetime.now(timezone.utc),
        captured_by=actor,
        content_sha256=digest,
        report=report,
    )


class InMemoryReportHistory:
    def __init__(self):
        self._lock = Lock()
        self._rows = {}

    def get(self, incident_id, version=None):
        with self._lock:
            rows = self._rows.get(incident_id, [])
            if version is None:
                return rows[-1] if rows else None
            return rows[version - 1] if 0 < version <= len(rows) else None

    def versions(self, incident_id, limit):
        with self._lock:
            return [ReportVersion.model_validate(item.model_dump()) for item in self._rows.get(incident_id, [])[-limit:][::-1]]

    def capture(self, incident_id, actor, build):
        with self._lock:
            rows = self._rows.setdefault(incident_id, [])
            latest = rows[-1] if rows else None
            snapshot = new_snapshot(latest, actor, build)
            if snapshot is not latest:
                rows.append(snapshot)
            return snapshot


class DatabaseReportHistory:
    def __init__(self, connect, *, postgres):
        self.connect = connect
        self.postgres = postgres
        self.bind = "%s" if postgres else "?"

    def _get(self, connection, incident_id, version=None):
        bind = self.bind
        sql = f"SELECT payload FROM incident_report_versions WHERE incident_id = {bind}"
        if version is not None:
            row = connection.execute(sql + f" AND version = {bind}", (incident_id, version)).fetchone()
        else:
            row = connection.execute(sql + " ORDER BY version DESC LIMIT 1", (incident_id,)).fetchone()
        return ReportSnapshot.model_validate_json(row[0]) if row else None

    def get(self, incident_id, version=None):
        with self.connect() as connection:
            return self._get(connection, incident_id, version)

    def versions(self, incident_id, limit):
        bind = self.bind
        with self.connect() as connection:
            rows = connection.execute(
                f"SELECT payload FROM incident_report_versions WHERE incident_id = {bind} ORDER BY version DESC LIMIT {bind}",
                (incident_id, limit),
            ).fetchall()
        return [ReportVersion.model_validate_json(row[0]) for row in rows]

    def capture(self, incident_id, actor, build):
        bind = self.bind
        with self.connect() as connection:
            if self.postgres:
                connection.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", ("report:" + incident_id,))
            else:
                connection.execute("BEGIN IMMEDIATE")
            latest = self._get(connection, incident_id)
            snapshot = new_snapshot(latest, actor, build)
            if snapshot is not latest:
                connection.execute(
                    f"INSERT INTO incident_report_versions (incident_id, version, payload) VALUES ({bind}, {bind}, {bind})",
                    (incident_id, snapshot.version, snapshot.model_dump_json()),
                )
        return snapshot
