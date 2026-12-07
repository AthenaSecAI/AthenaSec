import { useLiveData } from '../api/liveDataContext'
import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { friendlyTime, toAlertRecord } from '../api/adapters'
import type { ApiAlert } from '../api/apiTypes'
import { api } from '../api/client'
import type { AlertRecord } from '../types/alertsTypes'

import LiveInvestigationDetails from '../components/LiveInvestigationDetails'
import ResponsiveDetail from '../components/ResponsiveDetail'
import RiskRing from '../components/RiskRing'
import Segmented from '../components/Segmented'
import SeverityBadge from '../components/SeverityBadge'
import Tabs from '../components/Tabs'
import Timeline from '../components/Timeline'
import {
  alertResponseState,
  alertTimeline,
  executionFor,
} from '../data/statusSummary'
import { useSearchSelection } from '../hooks/useSearchSelection'
import { useSocState } from '../hooks/useSocState'
import type { SearchNavigationState } from '../types/searchTypes'
import { statusTone } from '../utils/statusTone'

type AlertView = 'decision' | 'all' | 'resolved'
type WorkspaceTab = 'overview' | 'evidence' | 'response'
type AlertOrder = 'recent' | 'oldest' | 'highest_risk' | 'lowest_risk'
type QueuePage = {
  items: ApiAlert[]
  total: number
  next_cursor: string | null
  queue_counts: { open: number; closed: number; all: number }
}

const attackGroups: Record<string, string> = {
  'Brute Force': 'brute_force',
  'Privilege Escalation': 'privilege',
  'Command and Control': 'command_and_control',
  Other: 'other',
}

const TABS = [
  { value: 'overview' as const, label: 'Overview' },
  { value: 'evidence' as const, label: 'Evidence' },
  { value: 'response' as const, label: 'Response' },
]

const linkState = (id: string): SearchNavigationState => ({ highlight: id })

function AlertsPage() {
  const live = useLiveData()
  const location = useLocation()
  const highlighted = (location.state as SearchNavigationState | null)?.highlight
  // Shared with the dashboard, top bar, sidebar and search (SocStateProvider)
  const {
    executions,
    cases,
    actions,
    currentUser,
    approvals,
    toggleAlertStatus,
    assignToMe,
  } = useSocState()

  const [view, setView] = useState<AlertView>('decision')
  const [searchQuery, setSearchQuery] = useState('')
  const [attackFilter, setAttackFilter] = useState('all')
  const [riskFilter, setRiskFilter] = useState('all')
  const [order, setOrder] = useState<AlertOrder>('recent')
  const [includeLowPriority, setIncludeLowPriority] = useState(false)
  const [position, setPosition] = useState<{ filters: string; cursors: (string | null)[] } | null>(null)
  const [queue, setQueue] = useState<{
    path: string; page: QueuePage | null; items: AlertRecord[]; error?: string
  } | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  // The alert as it was when chosen, so the panel stays open if a change moves it out of this view
  const [pinned, setPinned] = useState<AlertRecord | null>(null)
  // The details open in a side panel only when an alert is chosen
  const [detailOpen, setDetailOpen] = useState(false)
  const [tab, setTab] = useState<WorkspaceTab>('overview')

  const params = new URLSearchParams({ group_by_incident: 'true', order, limit: '25' })
  if (includeLowPriority) params.set('include_low_priority', 'true')
  if (searchQuery.trim()) params.set('search', searchQuery.trim())
  if (attackGroups[attackFilter]) params.set('attack_group', attackGroups[attackFilter])
  if (riskFilter !== 'all') params.set('risk_band', riskFilter)
  if (view !== 'all') params.set('analyst_status', view === 'decision' ? 'open' : 'closed')
  const filters = params.toString()
  const cursors = position?.filters === filters ? position.cursors : [null]
  const cursor = cursors.at(-1)
  if (cursor) params.set('cursor', cursor)
  const path = `/alerts?${params}`

  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(async () => {
      try {
        const page = await api<QueuePage>(path, { signal: controller.signal })
        if (!controller.signal.aborted) {
          setQueue({ path, page, items: page.items.map(toAlertRecord) })
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          setQueue((current) => ({
            path,
            page: current?.path === path ? current.page : null,
            items: current?.path === path ? current.items : [],
            error: error instanceof Error ? error.message : 'Alert queue unavailable',
          }))
        }
      }
    }, 150)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [path, live.alerts.items])

  const page = queue?.path === path ? queue.page : null
  const counts = page?.queue_counts ?? { open: 0, closed: 0, all: 0 }

  const views = [
    { value: 'decision' as const, label: 'Needs decision', count: counts.open },
    { value: 'all' as const, label: 'All alerts', count: counts.all },
    { value: 'resolved' as const, label: 'Resolved', count: counts.closed },
  ]

  const visibleAlerts = queue?.path === path ? queue.items : []

  // The chosen alert, shown in the side panel while it is open
  const selected = detailOpen
    ? visibleAlerts.find((alert) => alert.id === selectedId) ?? (pinned?.id === selectedId ? pinned : null)
    : null

  function resetFilters() {
    setSearchQuery('')
    setAttackFilter('all')
    setRiskFilter('all')
    setOrder('recent')
    setIncludeLowPriority(false)
  }

  function choose(alert: AlertRecord) {
    setSelectedId(alert.id)
    setPinned(alert)
    setTab('overview')
    setDetailOpen(true)
  }

  // Search and links from other pages: show everything, then select it
  useSearchSelection(
    highlighted ? [highlighted] : [],
    (alertId) => {
      setSelectedId(alertId)
      setTab('overview')
      setDetailOpen(true)
    },
    (alertId) => {
      setView('all')
      resetFilters()
      setIncludeLowPriority(true)
      setSearchQuery(alertId)
    },
  )

  // Inherit the linked case's assignment when the alert is unassigned.
  const assignedAnalystFor = (alert: {
    id: string
    incidentId?: string | null
    assignedAnalyst: string
  }): string => {
    if (alert.assignedAnalyst && alert.assignedAnalyst !== 'Unassigned') {
      return alert.assignedAnalyst
    }

    const linkedCase =
      cases.find((entry) => entry.sourceAlert === alert.id) ??
      cases.find((entry) => alert.incidentId && entry.incidentId === alert.incidentId)

    return linkedCase?.assignedAnalyst || 'Unassigned'
  }

  const run = selected ? executionFor(selected, executions) : undefined
  const state = selected ? alertResponseState(selected, executions, approvals) : null
  const caseItem = selected
    ? cases.find((entry) => entry.sourceAlert === selected.id || (
      selected.incidentId && entry.incidentId === selected.incidentId
    ))
    : undefined
  return (
    <section className="page active" data-page="alerts" data-page-name="Alerts" data-search-page>
      <div className="headline">
        <div>
          <h1>Alerts</h1>
          <p className="sub">
            {counts.open === 0
              ? 'No alerts need a decision.'
              : `${counts.open} ${counts.open === 1 ? 'alert needs' : 'alerts need'} a decision.`}
          </p>
        </div>

        <Segmented label="Show alerts" options={views} value={view} onChange={setView} />
      </div>

      <div className="toolbar">
        <input
          className="field-input"
          id="alertSearch"
          name="alertSearch"
          autoComplete="off"
          type="search"
          maxLength={250}
          aria-label="Search alerts"
          placeholder="Search alerts…"
          value={searchQuery}
          onChange={(event) => setSearchQuery(event.target.value)}
        />

        <select
          className="select-input"
          id="attackFilter"
          name="attackFilter"
          autoComplete="off"
          aria-label="Filter by attack type"
          value={attackFilter}
          onChange={(event) => setAttackFilter(event.target.value)}
        >
          <option value="all">All Attacks</option>
          <option value="Brute Force">Brute Force</option>
          <option value="Privilege Escalation">Privilege Escalation</option>
          <option value="Command and Control">Command and Control</option>
          <option value="Other">Other</option>
        </select>

        <select
          className="select-input"
          id="riskFilter"
          name="riskFilter"
          autoComplete="off"
          aria-label="Filter by risk score"
          value={riskFilter}
          onChange={(event) => setRiskFilter(event.target.value)}
        >
          <option value="all">All Risk Scores</option>
          <option value="low">Low (0-39)</option>
          <option value="medium">Medium (40-69)</option>
          <option value="high">High (70-89)</option>
          <option value="critical">Critical (90-100)</option>
        </select>

        <select
          className="select-input"
          id="riskSort"
          name="riskSort"
          autoComplete="off"
          aria-label="Sort alerts"
          value={order}
          onChange={(event) => setOrder(event.target.value as AlertOrder)}
        >
          <option value="recent">Most Recent</option>
          <option value="oldest">Oldest First</option>
          <option value="highest_risk">Highest Risk First</option>
          <option value="lowest_risk">Lowest Risk First</option>
        </select>

        <button className="btn" type="button" aria-pressed={includeLowPriority}
          onClick={() => setIncludeLowPriority((shown) => !shown)}>
          Include low-priority events
        </button>

        <button className="btn" type="button" onClick={resetFilters}>
          Reset Filters
        </button>

        <span className="pill blue" id="visibleAlertCount" role="status">
          {visibleAlerts.length} of {page?.total ?? 0} visible
        </span>
      </div>

      <div className="list-layout">
        <section className="card queue queue-wide" aria-label="Alert queue">
          {queue?.path === path && queue.error && <p role="alert">{queue.error}</p>}
          {!page ? (
            <p role="status">{queue?.path === path && queue.error ? 'Alert queue unavailable' : 'Loading alerts…'}</p>
          ) : visibleAlerts.length === 0 ? (
            <div className="empty">
              <p>No alerts match the selected view and filters.</p>
            </div>
          ) : (
            <ul className="queue-list">
              {visibleAlerts.map((alert) => {
                const itemState = alertResponseState(alert, executions, approvals)
                return (
                  <li key={alert.id}>
                    <button
                      type="button"
                      className="queue-item"
                      aria-pressed={alert.id === selected?.id}
                      aria-haspopup="dialog"
                      onClick={() => choose(alert)}
                      data-record-id={alert.id}
                    >
                      <RiskRing score={alert.risk} />
                      <span className="queue-text">
                        <span className="queue-title">
                          <span className="queue-name">{alert.attackType}</span>
                          <SeverityBadge severity={alert.severity} />
                        </span>
                        {/* Each address wraps as a whole, never mid-name */}
                        <span className="queue-route mono">
                          <span className="nowrap">{alert.sourceIp}</span> →{' '}
                          <span className="nowrap">{alert.destinationIp}</span>{' '}
                          <span className="nowrap">({alert.endpoint})</span>
                        </span>
                        <span className="queue-meta">
                          <span className="mono">{alert.incidentId ?? alert.id}</span> ·{' '}
                          <span className="mono">{alert.time}</span>,{' '}
                          <span className="nowrap">{assignedAnalystFor(alert)}</span>
                        </span>
                      </span>
                      <span className={`queue-state path-status ${statusTone(itemState)}`}>
                        {itemState}
                      </span>
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
          {(cursors.length > 1 || page?.next_cursor) && (
            <div className="toolbar queue-pager">
              <button className="btn" type="button" disabled={cursors.length < 2}
                onClick={() => setPosition({ filters, cursors: cursors.slice(0, -1) })}>
                Previous page
              </button>
              <button className="btn" type="button" disabled={!page?.next_cursor}
                onClick={() => setPosition({ filters, cursors: [...cursors, page?.next_cursor ?? null] })}>
                Next page
              </button>
            </div>
          )}
        </section>

        {selected && state && (
          <ResponsiveDetail
            open={detailOpen}
            onClose={() => setDetailOpen(false)}
            labelledBy="alertWorkspaceTitle"
            closeLabel="Close alert details"
            className="workspace"
            alwaysDrawer
          >
            <div className="workspace-head" data-workspace-id={selected.id}>
              <div className="dash-path-meta">
                <SeverityBadge severity={selected.severity} />
                <span className="mono">{selected.id}</span>
                <span className={`path-status ${statusTone(state)}`}>{state}</span>
              </div>
              <h2 className="workspace-title" id="alertWorkspaceTitle">
                {selected.attackType}
              </h2>
              <p className="dash-path-route mono">
                {selected.sourceIp} to {selected.endpoint}
              </p>
              {selected.detectionCount != null && (
                <p className="workspace-text">
                  {selected.detectionCount} related detections · First {friendlyTime(selected.firstDetectedAt)} · Latest {friendlyTime(selected.lastDetectedAt)}
                </p>
              )}

              <div className="workspace-actions">
                <button className="btn" type="button" onClick={() => {
                  // Stay on this alert even if closing moves it out of the list
                  setSelectedId(selected.id)
                  setPinned({ ...selected, status: selected.status === 'Closed' ? 'Open' : 'Closed' })
                  toggleAlertStatus(selected.id, selected)
                }}>
                  {selected.status === 'Closed' ? 'Reopen alert' : 'Close alert'}
                </button>
                {assignedAnalystFor(selected) === currentUser ? (
                  <span className="assigned-note">Assigned to you</span>
                ) : (
                  <button className="btn ghost" type="button" onClick={() => {
                    setSelectedId(selected.id)
                    setPinned({ ...selected, assignedAnalyst: currentUser })
                    assignToMe(selected.id, selected)
                  }}>
                    Assign to me
                  </button>
                )}
                {caseItem && (
                  <Link className="btn ghost" to="/app/cases" state={linkState(caseItem.id)}>
                    Open {caseItem.id}
                  </Link>
                )}
                {run && (
                  <Link className="btn ghost" to="/app/incident" state={linkState(run.id)}>
                    View {run.id}
                  </Link>
                )}
              </div>
            </div>

            <Tabs label="Alert details" tabs={TABS} value={tab} onChange={setTab}>
              {tab === 'overview' && (
                <>
                  <dl className="facts">
                    <div>
                      <dt>Source IP</dt>
                      <dd className="mono" data-field="sourceIp">{selected.sourceIp}</dd>
                    </div>
                    <div>
                      <dt>Destination IP</dt>
                      <dd className="mono" data-field="destinationIp">{selected.destinationIp}</dd>
                    </div>
                    <div>
                      <dt>Endpoint</dt>
                      <dd className="mono" data-field="endpoint">{selected.endpoint}</dd>
                    </div>
                    <div>
                      <dt>Risk score</dt>
                      <dd data-field="risk">{selected.risk} / 100</dd>
                    </div>
                    <div>
                      <dt>Status</dt>
                      <dd data-field="status">
                        <span className={`pill ${statusTone(selected.status)}`}>{selected.status}</span>
                      </dd>
                    </div>
                    <div>
                      <dt>Assigned analyst</dt>
                      <dd data-field="assignedAnalyst">{assignedAnalystFor(selected)}</dd>
                    </div>
                    <div>
                      <dt>Time</dt>
                      <dd className="mono" data-field="time">{selected.time}</dd>
                    </div>
                    <div>
                      <dt>MITRE ATT&amp;CK</dt>
                      <dd data-field="mitre">{selected.mitre}</dd>
                    </div>
                    <div>
                      <dt>Response</dt>
                      <dd data-field="response">
                        {run ? `${run.id}, ${run.result.toLowerCase()}` : 'None'}
                      </dd>
                    </div>
                  </dl>

                  <LiveInvestigationDetails alertId={selected.id} section="overview" />

                  <h3 className="workspace-subhead">Timeline</h3>
                  <Timeline
                    steps={alertTimeline(selected, executions, cases, actions, approvals)}
                    label={`${selected.id} timeline`}
                  />
                </>
              )}

              {tab === 'evidence' && <LiveInvestigationDetails alertId={selected.id} section="evidence" />}
              {tab === 'response' && <LiveInvestigationDetails alertId={selected.id} section="response" />}
            </Tabs>
          </ResponsiveDetail>
        )}
      </div>
    </section>
  )
}

export default AlertsPage