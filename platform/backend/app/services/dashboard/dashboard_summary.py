"""Dashboard summary, computed per request from the existing stores.

Nothing is stored or cached. Event counts (alerts, investigations, decided approvals,
cases opened) cover the chosen window; backlog counts (pending approvals, active cases)
are the current state and ignore the window. Zero is a real answer, not a placeholder.

The role selects the view, not the permissions: the Analyst view adds the caller's own
active cases; the Administrator view adds the response/execution mode.
"""

from collections import Counter
from datetime import datetime, timedelta, timezone

from app.schemas import (
    AlertsSummary,
    ApprovalsSummary,
    CasesSummary,
    DashboardSummary,
    InvestigationsSummary,
    ResponseSummary,
    SeriesPoint,
)
from app.services.dashboard.list_pagination import as_utc
from app.services.investigations.alert_queue import incident_queue

# window -> (bucket count, bucket size)
WINDOWS = {
    "24h": (24, timedelta(hours=1)),
    "7d": (7, timedelta(days=1)),
    "30d": (30, timedelta(days=1)),
}

INACTIVE_CASE_STATUSES = {"resolved", "closed"}
RECENT_ALERT_LIMIT = 5


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _floor(moment: datetime, step: timedelta) -> datetime:
    moment = as_utc(moment)

    if step >= timedelta(days=1):
        return moment.replace(hour=0, minute=0, second=0, microsecond=0)

    return moment.replace(minute=0, second=0, microsecond=0)


def window_bounds(window: str, now: datetime) -> tuple[datetime, list[datetime]]:
    count, step = WINDOWS[window]
    last = _floor(now, step)
    buckets = [last - step * offset for offset in range(count - 1, -1, -1)]

    return buckets[0], buckets


def _counts(values) -> dict[str, int]:
    return dict(sorted(Counter(values).items()))


def build_dashboard_summary(
    *,
    window: str,
    role: str,
    caller_id: str | None,
    now: datetime,
    investigation_store,
    response_store,
    workflow_store,
    runtime_status,
    group_by_incident: bool = False,
) -> DashboardSummary:
    now = as_utc(now)
    window_start, buckets = window_bounds(window, now)
    step = WINDOWS[window][1]

    alerts = investigation_store.list_alerts(since=window_start)
    alerts = [a for a in alerts if a.observed_at is not None]
    if group_by_incident:
        activities = investigation_store.incident_detection_activity()
        entries = incident_queue(investigation_store.list_alerts(), activities, "")
        alerts = [
            entry.model_copy(update={"observed_at": entry.last_detected_at})
            for entry in entries
            if entry.incident_id and entry.last_detected_at and window_start <= entry.last_detected_at <= now
        ]
        alerts.sort(key=lambda entry: (entry.observed_at, entry.incident_id), reverse=True)

    investigations = [
        i
        for i in investigation_store.list_investigations()
        if as_utc(i.started_at) >= window_start
    ]

    approvals = [approval for approval in response_store.list_approval_requests() if approval.archived_at is None]
    pending = sum(1 for a in approvals if a.status == "PENDING")
    decided = sum(
        1
        for a in approvals
        if a.status != "PENDING"
        and as_utc(a.decided_at or a.requested_at) >= window_start
    )

    cases = [case for case in response_store.list_all_incident_cases() if case.archived_at is None]
    active_cases = [c for c in cases if c.status not in INACTIVE_CASE_STATUSES]
    reported_cases = cases
    active_count = len(active_cases)
    opened_count = sum(as_utc(case.created_at) >= window_start for case in cases)
    if group_by_incident:
        case_by_incident = {}
        first_opened = {}
        for case in cases:
            key = case.incident_id
            ranking = (case.status not in INACTIVE_CASE_STATUSES, as_utc(case.updated_at), case.case_id)
            if key not in case_by_incident or ranking > case_by_incident[key][0]:
                case_by_incident[key] = (ranking, case)
            opened = as_utc(case.created_at)
            first_opened[key] = min(first_opened.get(key, opened), opened)
        reported_cases = [entry[1] for entry in case_by_incident.values()]
        active_count = len({case.incident_id for case in active_cases})
        opened_count = sum(window_start <= opened <= now for opened in first_opened.values())
        investigation_by_incident = {}
        for investigation in sorted(investigations, key=lambda item: (as_utc(item.started_at), item.investigation_id)):
            investigation_by_incident[investigation.incident_id] = investigation
        investigations = list(investigation_by_incident.values())

    my_cases = None

    if role == "Analyst" and caller_id is not None:
        owned = set()

        for case in active_cases:
            workflow = workflow_store.get_workflow(case.case_id)

            if workflow is not None and workflow.assigned_analyst == caller_id:
                owned.add(case.incident_id if group_by_incident else case.case_id)
        my_cases = len(owned)

    series = []

    if alerts:
        per_bucket = Counter(_floor(a.observed_at, step) for a in alerts)
        series = [
            SeriesPoint(bucket_start=bucket, alerts=per_bucket.get(bucket, 0))
            for bucket in buckets
        ]

    status = runtime_status() if role == "Administrator" else None

    return DashboardSummary(
        window=window,
        role=role,
        generated_at=now,
        window_start=window_start,
        alerts=AlertsSummary(
            total=len(alerts),
            by_classification=_counts(a.classification for a in alerts),
            by_risk_band=_counts(a.risk_assessment.band for a in alerts),
            by_status=_counts(a.status for a in alerts),
        ),
        investigations=InvestigationsSummary(
            total=len(investigations),
            by_status=_counts(i.status for i in investigations),
        ),
        approvals=ApprovalsSummary(pending=pending, decided=decided),
        cases=CasesSummary(
            active=active_count,
            by_status=_counts(c.status for c in reported_cases),
            opened_in_window=opened_count,
        ),
        my_cases=my_cases,
        response=(
            ResponseSummary(
                response_mode=status["response_mode"],
                operator_execution_enabled=status["operator_execution_enabled"],
                effective_execution_enabled=status["effective_execution_enabled"],
            )
            if status is not None
            else None
        ),
        recent_alerts=alerts[:RECENT_ALERT_LIMIT],
        series=series,
    )
