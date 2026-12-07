from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
import sqlite3
import psycopg
from psycopg.types.json import Jsonb
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from pathlib import Path
from typing import Iterable, Protocol

from app.services.storage.schema_bootstrap import postgres_schema_bootstrap_enabled
from app.services.investigations.report_history import DatabaseReportHistory, InMemoryReportHistory, REPORT_HISTORY_SQL
from app.schemas import (
    AlertListEntry,
    AttackClassification,
    CaseRecord,
    IncidentAlertRecord,
    IncidentCorrelationProfile,
    IncidentInvestigationRecord,
    IncidentRecord,
    InvestigationEvidenceRecord,
    InvestigationListEntry,
    InvestigationResponse,
    ResponseExecutionResult,
    ResponsePlan,
    InvestigationStepRecord,
)

_EARLIEST = datetime.min.replace(tzinfo=timezone.utc)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _coerce_time(
    value: datetime | str | None,
) -> datetime | None:
    if value is None:
        return None

    if isinstance(value, str):
        value = datetime.fromisoformat(value)

    return _utc(value)


def _newest_first(entries, time_of, id_of):
    # Newest first, id descending as tiebreaker, undated entries last.
    return sorted(
        entries,
        key=lambda entry: (
            time_of(entry) is not None,
            time_of(entry) or _EARLIEST,
            id_of(entry),
        ),
        reverse=True,
    )


def build_alert_list(
    rows: Iterable[
        tuple[
            InvestigationResponse,
            datetime | str | None,
        ]
    ],
    *,
    status: str | None = None,
    classification: AttackClassification | None = None,
    since: datetime | None = None,
) -> list[AlertListEntry]:
    since_utc = None if since is None else _utc(since)
    entries = []

    for investigation, observed in rows:
        observed_at = _coerce_time(observed)
        if observed_at is None and investigation.source == "wazuh":
            timestamp = investigation.alert_metadata.get("timestamp")
            if isinstance(timestamp, str):
                try:
                    observed_at = _coerce_time(timestamp)
                except ValueError:
                    pass

        if (
            status is not None
            and investigation.status != status
        ):
            continue

        if (
            classification is not None
            and investigation.analysis.classification
            != classification
        ):
            continue

        if since_utc is not None and (
            observed_at is None
            or observed_at < since_utc
        ):
            continue

        entries.append(
            AlertListEntry(
                alert_id=investigation.alert_id,
                incident_id=investigation.incident_id,
                investigation_id=(
                    investigation.investigation_id
                ),
                source=investigation.source,
                alert_metadata=(
                    investigation.alert_metadata
                ),
                status=investigation.status,
                observed_at=observed_at,
                investigated_at=investigation.investigated_at,
                classification=(
                    investigation.analysis.classification
                ),
                ml_prediction=investigation.ml_prediction,
                risk_assessment=(
                    investigation.risk_assessment
                ),
            )
        )

    return _newest_first(
        entries,
        lambda entry: entry.observed_at,
        lambda entry: entry.alert_id,
    )


def build_investigation_list(
    rows: Iterable[
        tuple[
            IncidentInvestigationRecord,
            InvestigationResponse | None,
        ]
    ],
    *,
    status: str | None = None,
    incident_id: str | None = None,
) -> list[InvestigationListEntry]:
    entries = []

    for record, summary in rows:
        if status is not None and record.status != status:
            continue

        if (
            incident_id is not None
            and record.incident_id != incident_id
        ):
            continue

        entries.append(
            InvestigationListEntry(
                **record.model_dump(),
                classification=(
                    None
                    if summary is None
                    else summary.analysis.classification
                ),
                risk_score=(
                    None
                    if summary is None
                    else summary.risk_assessment.score
                ),
                risk_band=(
                    None
                    if summary is None
                    else summary.risk_assessment.band
                ),
                policy_outcome=(
                    None
                    if summary is None
                    else summary.response_plan.status
                ),
            )
        )

    return _newest_first(
        entries,
        lambda entry: _utc(entry.started_at),
        lambda entry: entry.investigation_id,
    )


class InvestigationStore(Protocol):
    report_history: InMemoryReportHistory | DatabaseReportHistory

    def save_incident(
        self,
        incident: IncidentRecord,
    ) -> IncidentRecord:
        ...

    def get_incident(
        self,
        incident_id: str,
    ) -> IncidentRecord | None:
        ...

    def save_correlation_profile(
        self,
        profile: IncidentCorrelationProfile,
    ) -> IncidentCorrelationProfile:
        ...

    def get_correlation_profile(
        self,
        incident_id: str,
    ) -> IncidentCorrelationProfile | None:
        ...

    def list_correlation_candidates(
        self,
        *,
        classification: AttackClassification,
        observed_at: datetime,
        window: timedelta,
    ) -> list[IncidentCorrelationProfile]:
        ...

    def save_incident_alert(
        self,
        alert: IncidentAlertRecord,
    ) -> IncidentAlertRecord:
        ...

    def get_incident_alert(
        self,
        alert_id: str,
    ) -> IncidentAlertRecord | None:
        ...

    def incident_detection_activity(self) -> dict[str, tuple[datetime, datetime, int]]: ...

    def list_incident_alerts(
        self,
        incident_id: str,
        *,
        limit: int | None = None,
    ) -> list[IncidentAlertRecord]:
        ...

    def save_incident_investigation(
        self,
        investigation: IncidentInvestigationRecord,
    ) -> IncidentInvestigationRecord:
        ...

    def get_incident_investigation(
        self,
        investigation_id: str,
    ) -> IncidentInvestigationRecord | None:
        ...

    def list_incident_investigations(
        self,
        incident_id: str,
    ) -> list[IncidentInvestigationRecord]:
        ...

    def list_alerts(
        self,
        *,
        status: str | None = None,
        classification: AttackClassification | None = None,
        since: datetime | None = None,
    ) -> list[AlertListEntry]:
        ...

    def list_investigations(
        self,
        *,
        status: str | None = None,
        incident_id: str | None = None,
    ) -> list[InvestigationListEntry]:
        ...

    def save_investigation_evidence(
        self,
        evidence: InvestigationEvidenceRecord,
    ) -> InvestigationEvidenceRecord:
        ...

    def get_investigation_evidence(
        self,
        investigation_id: str,
        evidence_id: str,
    ) -> InvestigationEvidenceRecord | None:
        ...

    def list_investigation_evidence(
        self,
        investigation_id: str,
    ) -> list[InvestigationEvidenceRecord]:
        ...

    def save_investigation_step(
        self,
        step: InvestigationStepRecord,
    ) -> InvestigationStepRecord:
        ...

    def get_investigation_step(
        self,
        investigation_id: str,
        step_id: str,
    ) -> InvestigationStepRecord | None:
        ...

    def list_investigation_steps(
        self,
        investigation_id: str,
    ) -> list[InvestigationStepRecord]:
        ...

    def save(
        self,
        investigation: InvestigationResponse,
    ) -> InvestigationResponse:
        ...

    def get(
        self,
        alert_id: str,
    ) -> InvestigationResponse | None:
        ...

    def update_response_plan(
        self,
        alert_id: str,
        response_plan: ResponsePlan,
    ) -> InvestigationResponse:
        ...

    def update_execution_result(
        self,
        alert_id: str,
        execution_result: ResponseExecutionResult,
    ) -> InvestigationResponse:
        ...

    def save_case(
        self,
        case: CaseRecord,
    ) -> CaseRecord:
        ...

    def get_case(
        self,
        case_id: str,
    ) -> CaseRecord | None:
        ...

    def get_case_by_alert_id(
        self,
        alert_id: str,
    ) -> CaseRecord | None:
        ...


class InMemoryInvestigationStore:
    def __init__(self):
        self.report_history = InMemoryReportHistory()
        self._incidents: dict[
            str,
            IncidentRecord,
        ] = {}

        self._incident_alerts: dict[
            str,
            IncidentAlertRecord,
        ] = {}

        self._incident_investigations: dict[
            str,
            IncidentInvestigationRecord,
        ] = {}

        self._investigation_evidence: dict[
            tuple[str, str],
            InvestigationEvidenceRecord,
        ] = {}

        self._investigation_steps: dict[
            tuple[str, str],
            InvestigationStepRecord,
        ] = {}

        self._investigations: dict[
            str,
            InvestigationResponse,
        ] = {}

        self._cases: dict[
            str,
            CaseRecord,
        ] = {}

        self._correlation_profiles: dict[
            str,
            IncidentCorrelationProfile,
        ] = {}

    def save_incident(
        self,
        incident: IncidentRecord,
    ) -> IncidentRecord:
        self._incidents[
            incident.incident_id
        ] = incident

        return incident

    def get_incident(
        self,
        incident_id: str,
    ) -> IncidentRecord | None:
        return self._incidents.get(
            incident_id
        )

    def save_correlation_profile(
        self,
        profile: IncidentCorrelationProfile,
    ) -> IncidentCorrelationProfile:
        self._correlation_profiles[
            profile.incident_id
        ] = profile

        return profile

    def get_correlation_profile(
        self,
        incident_id: str,
    ) -> IncidentCorrelationProfile | None:
        return self._correlation_profiles.get(
            incident_id
        )

    def list_correlation_candidates(
        self,
        *,
        classification: AttackClassification,
        observed_at: datetime,
        window: timedelta,
    ) -> list[IncidentCorrelationProfile]:
        earliest_allowed = (
            observed_at
            - window
        )

        latest_allowed = (
            observed_at
            + window
        )

        candidates = [
            profile
            for profile
            in self._correlation_profiles.values()
            if (
                profile.classification
                == classification
                and profile.first_seen
                <= latest_allowed
                and profile.last_seen
                >= earliest_allowed
            )
        ]

        return sorted(
            candidates,
            key=lambda profile: (
                -profile.last_seen.timestamp(),
                profile.incident_id,
            ),
        )

    def save_incident_alert(
        self,
        alert: IncidentAlertRecord,
    ) -> IncidentAlertRecord:
        self._incident_alerts[
            alert.alert_id
        ] = alert

        return alert

    def get_incident_alert(
        self,
        alert_id: str,
    ) -> IncidentAlertRecord | None:
        return self._incident_alerts.get(
            alert_id
        )

    def incident_detection_activity(self) -> dict[str, tuple[datetime, datetime, int]]:
        activity = {}
        for alert in self._incident_alerts.values():
            observed = _utc(alert.observed_at)
            first, last, count = activity.get(alert.incident_id, (observed, observed, 0))
            activity[alert.incident_id] = min(first, observed), max(last, observed), count + 1
        return activity

    def list_incident_alerts(
        self,
        incident_id: str,
        *,
        limit: int | None = None,
    ) -> list[IncidentAlertRecord]:
        alerts = [
            alert
            for alert in self._incident_alerts.values()
            if alert.incident_id == incident_id
        ]

        return sorted(
            alerts,
            key=lambda alert: (
                alert.observed_at,
                alert.alert_id,
            ),
        )[:limit]

    def save_incident_investigation(
        self,
        investigation: IncidentInvestigationRecord,
    ) -> IncidentInvestigationRecord:
        self._incident_investigations[
            investigation.investigation_id
        ] = investigation

        return investigation

    def get_incident_investigation(
        self,
        investigation_id: str,
    ) -> IncidentInvestigationRecord | None:
        return self._incident_investigations.get(
            investigation_id
        )

    def list_incident_investigations(
        self,
        incident_id: str,
    ) -> list[IncidentInvestigationRecord]:
        investigations = [
            investigation
            for investigation
            in self._incident_investigations.values()
            if investigation.incident_id == incident_id
        ]

        return sorted(
            investigations,
            key=lambda investigation: (
                investigation.started_at,
                investigation.investigation_id,
            ),
        )

    def list_alerts(
        self,
        *,
        status: str | None = None,
        classification: AttackClassification | None = None,
        since: datetime | None = None,
    ) -> list[AlertListEntry]:
        return build_alert_list(
            (
                (
                    investigation,
                    (
                        self._incident_alerts[
                            alert_id
                        ].observed_at
                        if alert_id in self._incident_alerts
                        else None
                    ),
                )
                for alert_id, investigation
                in self._investigations.items()
            ),
            status=status,
            classification=classification,
            since=since,
        )

    def list_investigations(
        self,
        *,
        status: str | None = None,
        incident_id: str | None = None,
    ) -> list[InvestigationListEntry]:
        return build_investigation_list(
            (
                (
                    record,
                    self._investigations.get(
                        record.primary_alert_id
                    ),
                )
                for record
                in self._incident_investigations.values()
            ),
            status=status,
            incident_id=incident_id,
        )

    def save_investigation_evidence(
        self,
        evidence: InvestigationEvidenceRecord,
    ) -> InvestigationEvidenceRecord:
        key = (
            evidence.investigation_id,
            evidence.evidence_id,
        )

        self._investigation_evidence[
            key
        ] = evidence

        return evidence

    def get_investigation_evidence(
        self,
        investigation_id: str,
        evidence_id: str,
    ) -> InvestigationEvidenceRecord | None:
        return self._investigation_evidence.get(
            (
                investigation_id,
                evidence_id,
            )
        )

    def list_investigation_evidence(
        self,
        investigation_id: str,
    ) -> list[InvestigationEvidenceRecord]:
        evidence = [
            record
            for (
                stored_investigation_id,
                _,
            ), record
            in self._investigation_evidence.items()
            if (
                stored_investigation_id
                == investigation_id
            )
        ]

        return sorted(
            evidence,
            key=lambda record: (
                record.captured_at,
                record.evidence_id,
            ),
        )

    def save_investigation_step(
        self,
        step: InvestigationStepRecord,
    ) -> InvestigationStepRecord:
        key = (
            step.investigation_id,
            step.step_id,
        )

        self._investigation_steps[
            key
        ] = step

        return step

    def get_investigation_step(
        self,
        investigation_id: str,
        step_id: str,
    ) -> InvestigationStepRecord | None:
        return self._investigation_steps.get(
            (
                investigation_id,
                step_id,
            )
        )

    def list_investigation_steps(
        self,
        investigation_id: str,
    ) -> list[InvestigationStepRecord]:
        steps = [
            record
            for (
                stored_investigation_id,
                _,
            ), record
            in self._investigation_steps.items()
            if (
                stored_investigation_id
                == investigation_id
            )
        ]

        return sorted(
            steps,
            key=lambda record: (
                record.sequence,
                record.step_id,
            ),
        )

    def save(
        self,
        investigation: InvestigationResponse,
    ) -> InvestigationResponse:
        self._investigations[
            investigation.alert_id
        ] = investigation

        return investigation

    def get(
        self,
        alert_id: str,
    ) -> InvestigationResponse | None:
        return self._investigations.get(
            alert_id
        )

    def update_response_plan(
        self,
        alert_id: str,
        response_plan: ResponsePlan,
    ) -> InvestigationResponse:
        investigation = self.get(
            alert_id
        )

        if investigation is None:
            raise KeyError(
                f"Investigation {alert_id} was not found."
            )

        updated = investigation.model_copy(
            update={
                "response_plan": response_plan,
            }
        )

        self._investigations[
            alert_id
        ] = updated

        return updated

    def update_execution_result(
        self,
        alert_id: str,
        execution_result: ResponseExecutionResult,
    ) -> InvestigationResponse:
        investigation = self.get(
            alert_id
        )

        if investigation is None:
            raise KeyError(
                f"Investigation {alert_id} was not found."
            )

        updated = investigation.model_copy(
            update={
                "execution_result": execution_result,
            }
        )

        self._investigations[
            alert_id
        ] = updated

        return updated

    def save_case(
        self,
        case: CaseRecord,
    ) -> CaseRecord:
        self._cases[
            case.case_id
        ] = case

        return case

    def get_case(
        self,
        case_id: str,
    ) -> CaseRecord | None:
        return self._cases.get(
            case_id
        )

    def get_case_by_alert_id(
        self,
        alert_id: str,
    ) -> CaseRecord | None:
        for case in self._cases.values():
            if case.alert_id == alert_id:
                return case

        return None


class SQLiteInvestigationStore:
    def __init__(
        self,
        database_path: str | Path,
    ):
        self.database_path = Path(
            database_path
        )

        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.report_history = DatabaseReportHistory(self._connect, postgres=False)
        self._initialize_database()

    def _connect(
        self,
    ) -> sqlite3.Connection:
        return sqlite3.connect(
            self.database_path
        )

    def _initialize_database(
        self,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                )
                """
            )
            connection.execute(REPORT_HISTORY_SQL)

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_alerts (
                    alert_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    FOREIGN KEY (incident_id)
                        REFERENCES incidents(incident_id)
                        ON DELETE CASCADE
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_investigations (
                    investigation_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    primary_alert_id TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    FOREIGN KEY (incident_id)
                        REFERENCES incidents(incident_id)
                        ON DELETE CASCADE,
                    FOREIGN KEY (primary_alert_id)
                        REFERENCES incident_alerts(alert_id)
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_investigations_incident_id
                ON incident_investigations(incident_id)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_investigations_started_at
                ON incident_investigations(started_at)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_evidence (
                    investigation_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (
                        investigation_id,
                        evidence_id
                    ),
                    FOREIGN KEY (investigation_id)
                        REFERENCES incident_investigations(
                            investigation_id
                        )
                        ON DELETE CASCADE
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_steps (
                    step_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    step_type TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    UNIQUE (
                        investigation_id,
                        sequence
                    ),
                    FOREIGN KEY (investigation_id)
                        REFERENCES incident_investigations(
                            investigation_id
                        )
                        ON DELETE CASCADE
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_investigation_steps_investigation_id
                ON investigation_steps(
                    investigation_id
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_investigation_evidence_captured_at
                ON investigation_evidence(captured_at)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_alerts_incident_id
                ON incident_alerts(incident_id)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_alerts_observed_at
                ON incident_alerts(observed_at)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    alert_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS
                incident_correlation_profiles (
                    incident_id TEXT PRIMARY KEY,
                    classification TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_correlation_profiles_lookup
                ON incident_correlation_profiles(
                    classification,
                    last_seen,
                    first_seen
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL
                )
                """
            )

    def save_incident(
        self,
        incident: IncidentRecord,
    ) -> IncidentRecord:
        payload = incident.model_dump_json()

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id,
                    payload
                )
                VALUES (?, ?)
                """,
                (
                    incident.incident_id,
                    payload,
                ),
            )

        return incident

    def get_incident(
        self,
        incident_id: str,
    ) -> IncidentRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM incidents
                WHERE incident_id = ?
                """,
                (
                    incident_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return IncidentRecord.model_validate_json(
            row[0]
        )

    def save_correlation_profile(
        self,
        profile: IncidentCorrelationProfile,
    ) -> IncidentCorrelationProfile:
        payload = (
            profile.model_dump_json()
        )

        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO incident_correlation_profiles (
                    incident_id,
                    classification,
                    first_seen,
                    last_seen,
                    payload
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (incident_id)
                DO UPDATE SET
                    classification = excluded.classification,
                    first_seen = excluded.first_seen,
                    last_seen = excluded.last_seen,
                    payload = excluded.payload
                """,
                (
                    profile.incident_id,
                    profile.classification,
                    profile.first_seen.isoformat(),
                    profile.last_seen.isoformat(),
                    payload,
                ),
            )

        return profile

    def get_correlation_profile(
        self,
        incident_id: str,
    ) -> IncidentCorrelationProfile | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM incident_correlation_profiles
                WHERE incident_id = ?
                """,
                (
                    incident_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            IncidentCorrelationProfile
            .model_validate_json(
                row[0]
            )
        )

    def list_correlation_candidates(
        self,
        *,
        classification: AttackClassification,
        observed_at: datetime,
        window: timedelta,
    ) -> list[IncidentCorrelationProfile]:
        earliest_allowed = (
            observed_at
            - window
        )

        latest_allowed = (
            observed_at
            + window
        )

        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM incident_correlation_profiles
                WHERE classification = ?
                AND first_seen <= ?
                AND last_seen >= ?
                ORDER BY last_seen DESC, incident_id ASC
                """,
                (
                    classification,
                    latest_allowed.isoformat(),
                    earliest_allowed.isoformat(),
                ),
            ).fetchall()

        return [
            (
                IncidentCorrelationProfile
                .model_validate_json(
                    row[0]
                )
            )
            for row in rows
        ]

    def save_incident_alert(
        self,
        alert: IncidentAlertRecord,
    ) -> IncidentAlertRecord:
        payload = alert.model_dump_json()

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO incident_alerts (
                    alert_id,
                    incident_id,
                    observed_at,
                    payload
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.incident_id,
                    _utc(alert.observed_at).isoformat(),
                    payload,
                ),
            )

        return alert

    def get_incident_alert(
        self,
        alert_id: str,
    ) -> IncidentAlertRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM incident_alerts
                WHERE alert_id = ?
                """,
                (
                    alert_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return IncidentAlertRecord.model_validate_json(
            row[0]
        )

    def incident_detection_activity(self) -> dict[str, tuple[datetime, datetime, int]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT incident_id, MIN(observed_at), MAX(observed_at), COUNT(*) "
                "FROM incident_alerts GROUP BY incident_id"
            ).fetchall()
        return {
            incident_id: (_coerce_time(first), _coerce_time(last), count)
            for incident_id, first, last, count in rows
        }

    def list_incident_alerts(
        self,
        incident_id: str,
        *,
        limit: int | None = None,
    ) -> list[IncidentAlertRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM incident_alerts
                WHERE incident_id = ?
                ORDER BY observed_at ASC, alert_id ASC
                LIMIT ?
                """,
                (
                    incident_id,
                    (-1 if limit is None else limit),
                ),
            ).fetchall()

        return [
            IncidentAlertRecord.model_validate_json(
                row[0]
            )
            for row in rows
        ]

    def save_incident_investigation(
        self,
        investigation: IncidentInvestigationRecord,
    ) -> IncidentInvestigationRecord:
        payload = (
            investigation.model_dump_json()
        )

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO incident_investigations (
                    investigation_id,
                    incident_id,
                    primary_alert_id,
                    started_at,
                    updated_at,
                    payload
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation.investigation_id,
                    investigation.incident_id,
                    investigation.primary_alert_id,
                    investigation.started_at.isoformat(),
                    investigation.updated_at.isoformat(),
                    payload,
                ),
            )

        return investigation

    def get_incident_investigation(
        self,
        investigation_id: str,
    ) -> IncidentInvestigationRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM incident_investigations
                WHERE investigation_id = ?
                """,
                (
                    investigation_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            IncidentInvestigationRecord
            .model_validate_json(
                row[0]
            )
        )

    def list_incident_investigations(
        self,
        incident_id: str,
    ) -> list[IncidentInvestigationRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM incident_investigations
                WHERE incident_id = ?
                ORDER BY started_at ASC, investigation_id ASC
                """,
                (
                    incident_id,
                ),
            ).fetchall()

        return [
            (
                IncidentInvestigationRecord
                .model_validate_json(
                    row[0]
                )
            )
            for row in rows
        ]

    def list_alerts(
        self,
        *,
        status: str | None = None,
        classification: AttackClassification | None = None,
        since: datetime | None = None,
    ) -> list[AlertListEntry]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT i.payload, a.observed_at
                FROM investigations i
                LEFT JOIN incident_alerts a
                    ON a.alert_id = i.alert_id
                """
            ).fetchall()

        return build_alert_list(
            (
                (
                    InvestigationResponse
                    .model_validate_json(row[0]),
                    row[1],
                )
                for row in rows
            ),
            status=status,
            classification=classification,
            since=since,
        )

    def list_investigations(
        self,
        *,
        status: str | None = None,
        incident_id: str | None = None,
    ) -> list[InvestigationListEntry]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT ii.payload, i.payload
                FROM incident_investigations ii
                LEFT JOIN investigations i
                    ON i.alert_id = ii.primary_alert_id
                """
            ).fetchall()

        return build_investigation_list(
            (
                (
                    IncidentInvestigationRecord
                    .model_validate_json(row[0]),
                    (
                        None
                        if row[1] is None
                        else InvestigationResponse
                        .model_validate_json(row[1])
                    ),
                )
                for row in rows
            ),
            status=status,
            incident_id=incident_id,
        )

    def save_investigation_evidence(
        self,
        evidence: InvestigationEvidenceRecord,
    ) -> InvestigationEvidenceRecord:
        payload = evidence.model_dump_json()

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO investigation_evidence (
                    investigation_id,
                    evidence_id,
                    captured_at,
                    payload
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    evidence.investigation_id,
                    evidence.evidence_id,
                    evidence.captured_at.isoformat(),
                    payload,
                ),
            )

        return evidence

    def get_investigation_evidence(
        self,
        investigation_id: str,
        evidence_id: str,
    ) -> InvestigationEvidenceRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM investigation_evidence
                WHERE investigation_id = ?
                AND evidence_id = ?
                """,
                (
                    investigation_id,
                    evidence_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            InvestigationEvidenceRecord
            .model_validate_json(
                row[0]
            )
        )

    def list_investigation_evidence(
        self,
        investigation_id: str,
    ) -> list[InvestigationEvidenceRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM investigation_evidence
                WHERE investigation_id = ?
                ORDER BY captured_at ASC, evidence_id ASC
                """,
                (
                    investigation_id,
                ),
            ).fetchall()

        return [
            (
                InvestigationEvidenceRecord
                .model_validate_json(
                    row[0]
                )
            )
            for row in rows
        ]

    def save_investigation_step(
        self,
        step: InvestigationStepRecord,
    ) -> InvestigationStepRecord:
        payload = step.model_dump_json()

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO investigation_steps (
                    step_id,
                    investigation_id,
                    sequence,
                    step_type,
                    recorded_at,
                    payload
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    step.step_id,
                    step.investigation_id,
                    step.sequence,
                    step.step_type,
                    step.recorded_at.isoformat(),
                    payload,
                ),
            )

        return step

    def get_investigation_step(
        self,
        investigation_id: str,
        step_id: str,
    ) -> InvestigationStepRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM investigation_steps
                WHERE investigation_id = ?
                AND step_id = ?
                """,
                (
                    investigation_id,
                    step_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            InvestigationStepRecord
            .model_validate_json(
                row[0]
            )
        )

    def list_investigation_steps(
        self,
        investigation_id: str,
    ) -> list[InvestigationStepRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM investigation_steps
                WHERE investigation_id = ?
                ORDER BY sequence ASC, step_id ASC
                """,
                (
                    investigation_id,
                ),
            ).fetchall()

        return [
            (
                InvestigationStepRecord
                .model_validate_json(
                    row[0]
                )
            )
            for row in rows
        ]

    def save(
        self,
        investigation: InvestigationResponse,
    ) -> InvestigationResponse:
        payload = investigation.model_dump_json()

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO investigations (
                    alert_id,
                    payload
                )
                VALUES (?, ?)
                """,
                (
                    investigation.alert_id,
                    payload,
                ),
            )

        return investigation

    def get(
        self,
        alert_id: str,
    ) -> InvestigationResponse | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM investigations
                WHERE alert_id = ?
                """,
                (
                    alert_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return InvestigationResponse.model_validate_json(
            row[0]
        )

    def update_response_plan(
        self,
        alert_id: str,
        response_plan: ResponsePlan,
    ) -> InvestigationResponse:
        investigation = self.get(
            alert_id
        )

        if investigation is None:
            raise KeyError(
                f"Investigation {alert_id} was not found."
            )

        updated = investigation.model_copy(
            update={
                "response_plan": response_plan,
            }
        )

        return self.save(
            updated
        )

    def update_execution_result(
        self,
        alert_id: str,
        execution_result: ResponseExecutionResult,
    ) -> InvestigationResponse:
        investigation = self.get(
            alert_id
        )

        if investigation is None:
            raise KeyError(
                f"Investigation {alert_id} was not found."
            )

        updated = investigation.model_copy(
            update={
                "execution_result": execution_result,
            }
        )

        return self.save(
            updated
        )

    def save_case(
        self,
        case: CaseRecord,
    ) -> CaseRecord:
        payload = case.model_dump_json()

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO cases (
                    case_id,
                    alert_id,
                    payload
                )
                VALUES (?, ?, ?)
                """,
                (
                    case.case_id,
                    case.alert_id,
                    payload,
                ),
            )

        return case

    def get_case(
        self,
        case_id: str,
    ) -> CaseRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM cases
                WHERE case_id = ?
                """,
                (
                    case_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return CaseRecord.model_validate_json(
            row[0]
        )

    def get_case_by_alert_id(
        self,
        alert_id: str,
    ) -> CaseRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM cases
                WHERE alert_id = ?
                """,
                (
                    alert_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return CaseRecord.model_validate_json(
            row[0]
        )

class PostgresInvestigationStore:
    def __init__(
        self,
        database_url: str,
        *,
        connect=None,
    ):
        self.database_url = database_url
        self._correlation_connection = ContextVar("correlation_connection", default=None)
        self._wazuh_connection = ContextVar("wazuh_connection", default=None)

        if connect is None:
            connect = psycopg.connect

        self._connector = connect

        self.report_history = DatabaseReportHistory(
            lambda: self._connect(self.database_url), postgres=True,
        )
        if postgres_schema_bootstrap_enabled():
            self._initialize_database()

    @contextmanager
    def _connect(self, database_url, **options):
        active = self._wazuh_connection.get()
        if active is not None and not options.get("autocommit"):
            # Keep each previous connection lifetime as an independent transaction.
            # The advisory lock remains session-scoped and no transaction spans AI.
            with active.transaction():
                yield active
        else:
            with self._connector(database_url, **options) as connection:
                yield connection

    @contextmanager
    def try_wazuh_ingest_lock(self, correlation_key: str):
        # Session lock spans graph work without maintaining an open transaction.
        # The ingestion admission limit bounds reserved connections per process.
        with self._connect(self.database_url, autocommit=True, connect_timeout=3) as connection:
            acquired = connection.execute(
                "SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
                ("athenasec:wazuh-ingest:" + correlation_key,),
            ).fetchone()[0]
            if not acquired:
                yield False
                return
            token = self._wazuh_connection.set(connection)
            try:
                yield True
            finally:
                self._wazuh_connection.reset(token)

    def get_archived_wazuh_response(self, alert_id: str) -> InvestigationResponse | None:
        """Return the retained acknowledgement for a delivery archived by maintenance."""
        with self._connect(self.database_url, connect_timeout=3) as connection:
            # Row conversion keeps this application compatible with revision 0014.
            row = connection.execute(
                "SELECT to_jsonb(r)->'archived_response' FROM wazuh_delivery_receipts r WHERE alert_id = %s",
                (alert_id,),
            ).fetchone()
        if row is None or row[0] is None:
            return None
        return InvestigationResponse.model_validate(row[0])

    def record_wazuh_receipt(self, alert_id, original_event, *, ready=False, event_at=None, priority=0):
        """Record an external delivery and retain the first accepted payload."""
        with self._connect(self.database_url, connect_timeout=3) as connection:
            return connection.execute(
                """
                INSERT INTO wazuh_delivery_receipts
                    (alert_id, original_event, next_recovery_at, event_at, priority)
                VALUES (%s, %s, CURRENT_TIMESTAMP + %s * INTERVAL '1 second', %s, %s)
                ON CONFLICT (alert_id) DO UPDATE
                SET duplicate_deliveries = wazuh_delivery_receipts.duplicate_deliveries + 1
                RETURNING original_event, duplicate_deliveries = 0, completed_at IS NOT NULL
                """,
                (alert_id, Jsonb(original_event), 0 if ready else 30, event_at, priority),
            ).fetchone()

    def completed_manager_account_observations(self, asset, rule, location, account, earliest):
        exact = Jsonb({
            "agent": {"id": asset.agent_id, "name": asset.agent_name},
            "manager": {"name": asset.agent_name}, "rule": {"id": rule}, "location": location,
            "data": {"athenasec_observation": "manager-target-v1",
                     "athenasec_endpoint": {"account": {"name": account}}},
        })
        with self._connect(self.database_url, connect_timeout=3) as connection:
            rows = connection.execute(
                """
                SELECT original_event FROM wazuh_delivery_receipts
                WHERE completed_at IS NOT NULL AND completed_at >= %s
                  AND original_event @> %s
                ORDER BY completed_at DESC LIMIT 17
                """,
                (earliest, exact),
            ).fetchall()
        return [row[0] for row in rows] if len(rows) < 17 else []

    def count_incident_wazuh_redeliveries(self, incident_id: str) -> int:
        with self._connect(self.database_url, connect_timeout=3) as connection:
            row = connection.execute(
                """
                SELECT COALESCE(SUM(r.duplicate_deliveries), 0)::bigint
                FROM incident_alerts a
                JOIN wazuh_delivery_receipts r USING (alert_id)
                WHERE a.incident_id = %s
                """,
                (incident_id,),
            ).fetchone()
        return row[0]

    def update_wazuh_receipt(self, alert_id, *, completed=False, acknowledgement=None):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            result = connection.execute(
                """
                UPDATE wazuh_delivery_receipts
                SET attempted_at = CURRENT_TIMESTAMP,
                    completed_at = CASE WHEN %s THEN CURRENT_TIMESTAMP ELSE completed_at END,
                    archived_response = COALESCE(%s, archived_response)
                WHERE alert_id = %s AND completed_at IS NULL
                """,
                (
                    completed,
                    Jsonb(acknowledgement.model_dump(mode="json"))
                    if completed and acknowledgement is not None else None,
                    alert_id,
                ),
            )
            return result.rowcount == 1

    def pending_wazuh_receipts(self, limit):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            return connection.execute(
                """
                SELECT original_event FROM wazuh_delivery_receipts
                WHERE completed_at IS NULL
                ORDER BY attempted_at NULLS FIRST, received_at, alert_id
                LIMIT %s
                """,
                (limit,),
            ).fetchall()

    def due_wazuh_receipts(self, limit):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            rows = connection.execute(
                """
                SELECT original_event FROM wazuh_delivery_receipts
                WHERE completed_at IS NULL AND recovery_attempts < 6
                  AND next_recovery_at <= CURRENT_TIMESTAMP
                ORDER BY next_recovery_at, alert_id LIMIT %s
                """,
                (limit,),
            ).fetchall()
            exhausted = connection.execute(
                """SELECT count(*) FROM wazuh_delivery_receipts
                WHERE completed_at IS NULL AND recovery_attempts >= 6"""
            ).fetchone()[0]
        return rows, exhausted

    def scheduled_wazuh_receipts(self, *, urgent_only, limit=8):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            if urgent_only:
                return connection.execute("""
                    SELECT original_event FROM wazuh_delivery_receipts
                    WHERE completed_at IS NULL AND recovery_attempts < 6
                      AND next_recovery_at <= CURRENT_TIMESTAMP AND priority >= 12
                      AND event_at BETWEEN CURRENT_TIMESTAMP - INTERVAL '5 minutes'
                                       AND CURRENT_TIMESTAMP + INTERVAL '1 minute'
                    ORDER BY event_at, next_recovery_at, alert_id LIMIT %s
                """, (limit,)).fetchall()
            return connection.execute("""
                SELECT original_event FROM wazuh_delivery_receipts
                WHERE completed_at IS NULL AND recovery_attempts < 6
                  AND next_recovery_at <= CURRENT_TIMESTAMP
                ORDER BY next_recovery_at, alert_id LIMIT %s
            """, (limit,)).fetchall()

    def wazuh_workload(self):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            row = connection.execute("""
                SELECT count(*) FILTER (WHERE completed_at IS NULL),
                       count(*) FILTER (WHERE completed_at IS NULL AND recovery_attempts >= 6),
                       COALESCE(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP -
                           MIN(COALESCE(event_at, received_at)) FILTER (WHERE completed_at IS NULL)), 0),
                       count(*) FILTER (WHERE completed_at IS NULL AND next_recovery_at > CURRENT_TIMESTAMP),
                       count(*) FILTER (WHERE completed_at IS NULL AND recovery_attempts > 0),
                       count(*) FILTER (WHERE completed_at IS NULL
                           AND COALESCE(event_at, received_at) < CURRENT_TIMESTAMP - INTERVAL '5 minutes')
                FROM wazuh_delivery_receipts
                WHERE completed_at IS NULL
            """).fetchone()
        return dict(zip(("pending_receipts", "exhausted_receipts", "oldest_pending_seconds",
                         "deferred_retry_receipts", "pending_retried_receipts", "historical_pending_receipts"),
                        (max(0, int(value)) for value in row)))

    def count_incident_evidence(self, incident_id):
        with self._correlation_query() as connection:
            return connection.execute(
                "SELECT count(*) FROM incident_alerts WHERE incident_id = %s",
                (incident_id,),
            ).fetchone()[0]

    def recent_incident_evidence(self, incident_id, limit=9):
        with self._correlation_query() as connection:
            rows = connection.execute("""
                SELECT payload FROM incident_alerts WHERE incident_id = %s
                ORDER BY observed_at DESC, alert_id DESC LIMIT %s
            """, (incident_id, limit)).fetchall()
        return [IncidentAlertRecord.model_validate_json(row[0]) for row in reversed(rows)]

    def claim_wazuh_recovery(self, alert_id):
        # Caller holds the same scope advisory lock as the sender. Persist the
        # next retry before invoking the graph, including when this process dies.
        with self._connect(self.database_url, connect_timeout=3) as connection:
            row = connection.execute(
                """
                UPDATE wazuh_delivery_receipts
                SET recovery_attempts = recovery_attempts + 1,
                    attempted_at = CURRENT_TIMESTAMP,
                    next_recovery_at = CURRENT_TIMESTAMP
                        + make_interval(secs => 30 * power(2, recovery_attempts))
                WHERE alert_id = %s AND completed_at IS NULL AND recovery_attempts < 6
                  AND next_recovery_at <= CURRENT_TIMESTAMP
                RETURNING alert_id
                """,
                (alert_id,),
            ).fetchone()
        return row is not None

    @contextmanager
    def atomic_correlation(self):
        with self._connect(self.database_url, connect_timeout=3) as connection:
            token = self._correlation_connection.set(connection)
            try:
                yield
            finally:
                self._correlation_connection.reset(token)

    def _correlation_query(self):
        connection = self._correlation_connection.get()
        return nullcontext(connection) if connection is not None else self._connect(self.database_url)

    def _initialize_database(
        self,
    ) -> None:
        with self._connect(
            self.database_url
        ) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                )
                """
            )
            connection.execute(REPORT_HISTORY_SQL)

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_alerts (
                    alert_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    observed_at TIMESTAMPTZ NOT NULL,
                    payload TEXT NOT NULL,
                    FOREIGN KEY (incident_id)
                        REFERENCES incidents(incident_id)
                        ON DELETE CASCADE
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_investigations (
                    investigation_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    primary_alert_id TEXT NOT NULL,
                    started_at TIMESTAMPTZ NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL,
                    payload TEXT NOT NULL,
                    FOREIGN KEY (incident_id)
                        REFERENCES incidents(incident_id)
                        ON DELETE CASCADE,
                    FOREIGN KEY (primary_alert_id)
                        REFERENCES incident_alerts(alert_id)
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_investigations_incident_id
                ON incident_investigations(incident_id)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_investigations_started_at
                ON incident_investigations(started_at)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_evidence (
                    investigation_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    captured_at TIMESTAMPTZ NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (
                        investigation_id,
                        evidence_id
                    ),
                    FOREIGN KEY (investigation_id)
                        REFERENCES incident_investigations(
                            investigation_id
                        )
                        ON DELETE CASCADE
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_steps (
                    step_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    step_type TEXT NOT NULL,
                    recorded_at TIMESTAMPTZ NOT NULL,
                    payload TEXT NOT NULL,
                    UNIQUE (
                        investigation_id,
                        sequence
                    ),
                    FOREIGN KEY (investigation_id)
                        REFERENCES incident_investigations(
                            investigation_id
                        )
                        ON DELETE CASCADE
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_investigation_steps_investigation_id
                ON investigation_steps(
                    investigation_id
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_investigation_evidence_captured_at
                ON investigation_evidence(captured_at)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_alerts_incident_id
                ON incident_alerts(incident_id)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_alerts_observed_at
                ON incident_alerts(observed_at)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    alert_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS
                incident_correlation_profiles (
                    incident_id TEXT PRIMARY KEY,
                    classification TEXT NOT NULL,
                    first_seen TIMESTAMPTZ NOT NULL,
                    last_seen TIMESTAMPTZ NOT NULL,
                    payload TEXT NOT NULL,
                    FOREIGN KEY (incident_id)
                        REFERENCES incidents(incident_id)
                        ON DELETE CASCADE
                )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_incident_correlation_profiles_lookup
                ON incident_correlation_profiles(
                    classification,
                    last_seen,
                    first_seen
                )
                """
            )

    def save_incident(
        self,
        incident: IncidentRecord,
    ) -> IncidentRecord:
        payload = (
            incident.model_dump_json()
        )

        with self._correlation_query() as connection:
            connection.execute(
                """
                INSERT INTO incidents (
                    incident_id,
                    payload
                )
                VALUES (%s, %s)
                ON CONFLICT (incident_id)
                DO UPDATE SET
                    payload = EXCLUDED.payload
                """,
                (
                    incident.incident_id,
                    payload,
                ),
            )

        return incident

    def get_incident(
        self,
        incident_id: str,
    ) -> IncidentRecord | None:
        with self._correlation_query() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM incidents
                WHERE incident_id = %s
                """,
                (
                    incident_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            IncidentRecord
            .model_validate_json(
                row[0]
            )
        )

    def save_correlation_profile(
        self,
        profile: IncidentCorrelationProfile,
    ) -> IncidentCorrelationProfile:
        payload = (
            profile.model_dump_json()
        )

        with self._correlation_query() as connection:
            connection.execute(
                """
                INSERT INTO incident_correlation_profiles (
                    incident_id,
                    classification,
                    first_seen,
                    last_seen,
                    payload
                )
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (incident_id)
                DO UPDATE SET
                    classification = EXCLUDED.classification,
                    first_seen = EXCLUDED.first_seen,
                    last_seen = EXCLUDED.last_seen,
                    payload = EXCLUDED.payload
                """,
                (
                    profile.incident_id,
                    profile.classification,
                    profile.first_seen,
                    profile.last_seen,
                    payload,
                ),
            )

        return profile

    def get_correlation_profile(
        self,
        incident_id: str,
        *,
        connection=None,
    ) -> IncidentCorrelationProfile | None:
        query = nullcontext(connection) if connection is not None else self._correlation_query()
        with query as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM incident_correlation_profiles
                WHERE incident_id = %s
                """,
                (
                    incident_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            IncidentCorrelationProfile
            .model_validate_json(
                row[0]
            )
        )

    def list_correlation_candidates(
        self,
        *,
        classification: AttackClassification,
        observed_at: datetime,
        window: timedelta,
    ) -> list[IncidentCorrelationProfile]:
        earliest_allowed = (
            observed_at
            - window
        )

        latest_allowed = (
            observed_at
            + window
        )

        with self._correlation_query() as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM incident_correlation_profiles
                WHERE classification = %s
                AND first_seen <= %s
                AND last_seen >= %s
                ORDER BY last_seen DESC, incident_id ASC
                """,
                (
                    classification,
                    latest_allowed,
                    earliest_allowed,
                ),
            ).fetchall()

        return [
            (
                IncidentCorrelationProfile
                .model_validate_json(
                    row[0]
                )
            )
            for row in rows
        ]

    def save_incident_alert(
        self,
        alert: IncidentAlertRecord,
    ) -> IncidentAlertRecord:
        payload = (
            alert.model_dump_json()
        )

        with self._correlation_query() as connection:
            connection.execute(
                """
                INSERT INTO incident_alerts (
                    alert_id,
                    incident_id,
                    observed_at,
                    payload
                )
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (alert_id)
                DO UPDATE SET
                    incident_id = EXCLUDED.incident_id,
                    observed_at = EXCLUDED.observed_at,
                    payload = EXCLUDED.payload
                """,
                (
                    alert.alert_id,
                    alert.incident_id,
                    alert.observed_at,
                    payload,
                ),
            )

        return alert

    def get_incident_alert(
        self,
        alert_id: str,
    ) -> IncidentAlertRecord | None:
        with self._correlation_query() as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM incident_alerts
                WHERE alert_id = %s
                """,
                (
                    alert_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            IncidentAlertRecord
            .model_validate_json(
                row[0]
            )
        )

    def incident_detection_activity(self) -> dict[str, tuple[datetime, datetime, int]]:
        with self._connect(self.database_url) as connection:
            rows = connection.execute(
                "SELECT incident_id, MIN(observed_at), MAX(observed_at), COUNT(*) "
                "FROM incident_alerts GROUP BY incident_id"
            ).fetchall()
        return {
            incident_id: (_coerce_time(first), _coerce_time(last), count)
            for incident_id, first, last, count in rows
        }

    def list_incident_alerts(
        self,
        incident_id: str,
        *,
        limit: int | None = None,
    ) -> list[IncidentAlertRecord]:
        statement = """
            SELECT payload
            FROM incident_alerts
            WHERE incident_id = %s
            ORDER BY observed_at ASC, alert_id ASC
        """
        params = (incident_id,)
        if limit is not None:
            statement += " LIMIT %s"
            params += (limit,)
        with self._correlation_query() as connection:
            rows = connection.execute(statement, params).fetchall()

        return [
            IncidentAlertRecord.model_validate_json(
                row[0]
            )
            for row in rows
        ]

    def save_incident_investigation(
        self,
        investigation: IncidentInvestigationRecord,
    ) -> IncidentInvestigationRecord:
        payload = (
            investigation.model_dump_json()
        )

        with self._connect(
            self.database_url
        ) as connection:
            connection.execute(
                """
                INSERT INTO incident_investigations (
                    investigation_id,
                    incident_id,
                    primary_alert_id,
                    started_at,
                    updated_at,
                    payload
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (investigation_id)
                DO UPDATE SET
                    incident_id = EXCLUDED.incident_id,
                    primary_alert_id = EXCLUDED.primary_alert_id,
                    started_at = EXCLUDED.started_at,
                    updated_at = EXCLUDED.updated_at,
                    payload = EXCLUDED.payload
                """,
                (
                    investigation.investigation_id,
                    investigation.incident_id,
                    investigation.primary_alert_id,
                    investigation.started_at,
                    investigation.updated_at,
                    payload,
                ),
            )

        return investigation

    def get_incident_investigation(
        self,
        investigation_id: str,
        *,
        connection=None,
    ) -> IncidentInvestigationRecord | None:
        query = nullcontext(connection) if connection is not None else self._connect(
            self.database_url
        )
        with query as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM incident_investigations
                WHERE investigation_id = %s
                """,
                (
                    investigation_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            IncidentInvestigationRecord
            .model_validate_json(
                row[0]
            )
        )

    def list_incident_investigations(
        self,
        incident_id: str,
        *,
        connection=None,
    ) -> list[IncidentInvestigationRecord]:
        query = nullcontext(connection) if connection is not None else self._connect(
            self.database_url
        )
        with query as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM incident_investigations
                WHERE incident_id = %s
                ORDER BY started_at ASC, investigation_id ASC
                """,
                (
                    incident_id,
                ),
            ).fetchall()

        return [
            (
                IncidentInvestigationRecord
                .model_validate_json(
                    row[0]
                )
            )
            for row in rows
        ]

    def list_alerts(
        self,
        *,
        status: str | None = None,
        classification: AttackClassification | None = None,
        since: datetime | None = None,
    ) -> list[AlertListEntry]:
        with self._connect(
            self.database_url
        ) as connection:
            rows = connection.execute(
                """
                SELECT i.payload, a.observed_at
                FROM investigations i
                LEFT JOIN incident_alerts a
                    ON a.alert_id = i.alert_id
                """
            ).fetchall()

        return build_alert_list(
            (
                (
                    InvestigationResponse
                    .model_validate_json(row[0]),
                    row[1],
                )
                for row in rows
            ),
            status=status,
            classification=classification,
            since=since,
        )

    def list_investigations(
        self,
        *,
        status: str | None = None,
        incident_id: str | None = None,
    ) -> list[InvestigationListEntry]:
        with self._connect(
            self.database_url
        ) as connection:
            rows = connection.execute(
                """
                SELECT ii.payload, i.payload
                FROM incident_investigations ii
                LEFT JOIN investigations i
                    ON i.alert_id = ii.primary_alert_id
                """
            ).fetchall()

        return build_investigation_list(
            (
                (
                    IncidentInvestigationRecord
                    .model_validate_json(row[0]),
                    (
                        None
                        if row[1] is None
                        else InvestigationResponse
                        .model_validate_json(row[1])
                    ),
                )
                for row in rows
            ),
            status=status,
            incident_id=incident_id,
        )

    def save_investigation_evidence(
        self,
        evidence: InvestigationEvidenceRecord,
    ) -> InvestigationEvidenceRecord:
        payload = (
            evidence.model_dump_json()
        )

        with self._connect(
            self.database_url
        ) as connection:
            connection.execute(
                """
                INSERT INTO investigation_evidence (
                    investigation_id,
                    evidence_id,
                    captured_at,
                    payload
                )
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (
                    investigation_id,
                    evidence_id
                )
                DO UPDATE SET
                    captured_at = EXCLUDED.captured_at,
                    payload = EXCLUDED.payload
                """,
                (
                    evidence.investigation_id,
                    evidence.evidence_id,
                    evidence.captured_at,
                    payload,
                ),
            )

        return evidence

    def get_investigation_evidence(
        self,
        investigation_id: str,
        evidence_id: str,
    ) -> InvestigationEvidenceRecord | None:
        with self._connect(
            self.database_url
        ) as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM investigation_evidence
                WHERE investigation_id = %s
                AND evidence_id = %s
                """,
                (
                    investigation_id,
                    evidence_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            InvestigationEvidenceRecord
            .model_validate_json(
                row[0]
            )
        )

    def list_investigation_evidence(
        self,
        investigation_id: str,
    ) -> list[InvestigationEvidenceRecord]:
        with self._connect(
            self.database_url
        ) as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM investigation_evidence
                WHERE investigation_id = %s
                ORDER BY captured_at ASC, evidence_id ASC
                """,
                (
                    investigation_id,
                ),
            ).fetchall()

        return [
            (
                InvestigationEvidenceRecord
                .model_validate_json(
                    row[0]
                )
            )
            for row in rows
        ]

    def save_investigation_step(
        self,
        step: InvestigationStepRecord,
    ) -> InvestigationStepRecord:
        payload = step.model_dump_json()

        with self._connect(
            self.database_url
        ) as connection:
            connection.execute(
                """
                INSERT INTO investigation_steps (
                    step_id,
                    investigation_id,
                    sequence,
                    step_type,
                    recorded_at,
                    payload
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (step_id)
                DO UPDATE SET
                    investigation_id = EXCLUDED.investigation_id,
                    sequence = EXCLUDED.sequence,
                    step_type = EXCLUDED.step_type,
                    recorded_at = EXCLUDED.recorded_at,
                    payload = EXCLUDED.payload
                """,
                (
                    step.step_id,
                    step.investigation_id,
                    step.sequence,
                    step.step_type,
                    step.recorded_at,
                    payload,
                ),
            )

        return step

    def get_investigation_step(
        self,
        investigation_id: str,
        step_id: str,
    ) -> InvestigationStepRecord | None:
        with self._connect(
            self.database_url
        ) as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM investigation_steps
                WHERE investigation_id = %s
                AND step_id = %s
                """,
                (
                    investigation_id,
                    step_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            InvestigationStepRecord
            .model_validate_json(
                row[0]
            )
        )

    def list_investigation_steps(
        self,
        investigation_id: str,
    ) -> list[InvestigationStepRecord]:
        with self._connect(
            self.database_url
        ) as connection:
            rows = connection.execute(
                """
                SELECT payload
                FROM investigation_steps
                WHERE investigation_id = %s
                ORDER BY sequence ASC, step_id ASC
                """,
                (
                    investigation_id,
                ),
            ).fetchall()

        return [
            (
                InvestigationStepRecord
                .model_validate_json(
                    row[0]
                )
            )
            for row in rows
        ]

    def save(
        self,
        investigation: InvestigationResponse,
    ) -> InvestigationResponse:
        payload = (
            investigation.model_dump_json()
        )

        with self._connect(
            self.database_url
        ) as connection:
            connection.execute(
                """
                INSERT INTO investigations (
                    alert_id,
                    payload
                )
                VALUES (%s, %s)
                ON CONFLICT (alert_id)
                DO UPDATE SET
                    payload = EXCLUDED.payload
                """,
                (
                    investigation.alert_id,
                    payload,
                ),
            )

        return investigation

    def get(
        self,
        alert_id: str,
        *,
        connection=None,
    ) -> InvestigationResponse | None:
        query = nullcontext(connection) if connection is not None else self._connect(
            self.database_url
        )
        with query as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM investigations
                WHERE alert_id = %s
                """,
                (
                    alert_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            InvestigationResponse
            .model_validate_json(
                row[0]
            )
        )

    def update_response_plan(
        self,
        alert_id: str,
        response_plan: ResponsePlan,
    ) -> InvestigationResponse:
        investigation = self.get(
            alert_id
        )

        if investigation is None:
            raise KeyError(
                f"Investigation {alert_id} was not found."
            )

        updated = investigation.model_copy(
            update={
                "response_plan": response_plan,
            }
        )

        return self.save(
            updated
        )

    def update_execution_result(
        self,
        alert_id: str,
        execution_result: ResponseExecutionResult,
    ) -> InvestigationResponse:
        investigation = self.get(
            alert_id
        )

        if investigation is None:
            raise KeyError(
                f"Investigation {alert_id} was not found."
            )

        updated = investigation.model_copy(
            update={
                "execution_result": execution_result,
            }
        )

        return self.save(
            updated
        )

    def save_case(
        self,
        case: CaseRecord,
    ) -> CaseRecord:
        payload = case.model_dump_json()

        with self._connect(
            self.database_url
        ) as connection:
            connection.execute(
                """
                INSERT INTO cases (
                    case_id,
                    alert_id,
                    payload
                )
                VALUES (%s, %s, %s)
                ON CONFLICT (case_id)
                DO UPDATE SET
                    alert_id = EXCLUDED.alert_id,
                    payload = EXCLUDED.payload
                """,
                (
                    case.case_id,
                    case.alert_id,
                    payload,
                ),
            )

        return case

    def get_case(
        self,
        case_id: str,
    ) -> CaseRecord | None:
        with self._connect(
            self.database_url
        ) as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM cases
                WHERE case_id = %s
                """,
                (
                    case_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            CaseRecord
            .model_validate_json(
                row[0]
            )
        )

    def get_case_by_alert_id(
        self,
        alert_id: str,
    ) -> CaseRecord | None:
        with self._connect(
            self.database_url
        ) as connection:
            row = connection.execute(
                """
                SELECT payload
                FROM cases
                WHERE alert_id = %s
                """,
                (
                    alert_id,
                ),
            ).fetchone()

        if row is None:
            return None

        return (
            CaseRecord
            .model_validate_json(
                row[0]
            )
        )