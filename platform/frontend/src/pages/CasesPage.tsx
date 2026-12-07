import { useEffect, useMemo, useRef, useState } from 'react'
import type { PointerEvent as ReactPointerEvent } from 'react'
import { Link } from 'react-router-dom'

import { api } from '../api/client'
import { toCaseRecord } from '../api/adapters'
import type { ApiCase } from '../api/apiTypes'
import { useLiveData } from '../api/liveDataContext'
import ResponsiveDetail from '../components/ResponsiveDetail'
import { EvidenceValue, IncidentReport, TechnicalEvidence } from '../components/LiveInvestigationDetails'
import SeverityBadge from '../components/SeverityBadge'
import Timeline from '../components/Timeline'
import { caseTimeline } from '../data/statusSummary'
import { useSearchSelection } from '../hooks/useSearchSelection'
import { useSocState } from '../hooks/useSocState'
import type { CaseRecord } from '../types/casesTypes'
import type { SearchNavigationState } from '../types/searchTypes'
import type { CaseActionState } from '../types/socTypes'
import { statusTone } from '../utils/statusTone'

const linkState = (id: string): SearchNavigationState => ({ highlight: id })

/*
  Board columns, in reading order. A case's column comes from the data the
  backend already keeps: an open case nobody has taken is Open, an open case
  with an analyst is Investigating, and a closed case is Resolved.
*/
type ColumnKey = 'open' | 'investigating' | 'resolved'

const COLUMNS: { key: ColumnKey; label: string }[] = [
  { key: 'open', label: 'Open' },
  { key: 'investigating', label: 'Investigating' },
  { key: 'resolved', label: 'Resolved' },
]

const columnFor = (caseItem: CaseRecord): ColumnKey =>
  caseItem.status === 'Closed'
    ? 'resolved'
    : caseItem.assignedAnalyst === 'Unassigned'
      ? 'open'
      : 'investigating'

/*
  Where a dragged case may go. Resolved closes it, Investigating takes it
  (and reopens it when it was closed). Open only takes back a closed case
  nobody was assigned to: an analyst can't be removed from a case here.
*/
function canMove(caseItem: CaseRecord, target: ColumnKey) {
  const from = columnFor(caseItem)
  if (from === target) return false
  if (target === 'open') return from === 'resolved' && caseItem.assignedAnalyst === 'Unassigned'
  return true
}

// How far the pointer moves before a press becomes a drag, in pixels
const DRAG_THRESHOLD = 6

type DragState = {
  caseItem: CaseRecord
  x: number
  y: number
  offsetX: number
  offsetY: number
  width: number
  over: ColumnKey | null
}

const doneCount = (actions: CaseActionState[]) =>
  actions.filter((action) => action.done).length

const MAX_CASES_PER_UPDATE = 500

const caseIncident = (caseItem: CaseRecord) => caseItem.incidentId ?? caseItem.id

function CasesPage() {
  // Shared with the sidebar badge, search, dashboard and Alerts page
  const {
    cases,
    caseActions,
    caseEvents,
    currentUser,
    toggleCaseStatus,
    toggleCaseAction,
    assignCaseToMe,
  } = useSocState()

  const live = useLiveData()
  const [selecting, setSelecting] = useState(false)
  const [checked, setChecked] = useState<string[]>([])
  const [closing, setClosing] = useState(false)
  const [bulkMessage, setBulkMessage] = useState('')

  async function closeSelected() {
    if (closing || !checked.length || checked.length > MAX_CASES_PER_UPDATE) return
    setClosing(true)
    setBulkMessage('')
    try {
      const results = await api<{ case_id: string; outcome: string }[]>('/cases/status/bulk', {
        method: 'POST',
        timeoutMs: 60000,
        body: { case_ids: checked, status: 'closed' },
      })
      const updated = results.filter(({ outcome }) => outcome === 'updated').length
      const unchanged = results.filter(({ outcome }) => outcome === 'unchanged').length
      const protectedCases = results.filter(({ outcome }) => outcome === 'protected').length
      const failed = results.length - updated - unchanged - protectedCases
      setBulkMessage(`${updated} closed, ${unchanged} already closed, ${protectedCases} have an unresolved response, ${failed} could not be updated.`)
      setChecked(results.filter(({ outcome }) => outcome === 'unavailable').map(({ case_id }) => case_id))
      live.refresh()
    } catch (error) {
      setBulkMessage(error instanceof Error ? error.message : 'Could not confirm that the cases were closed.')
      live.refresh()
    } finally {
      setClosing(false)
    }
  }

  const [searchQuery, setSearchQuery] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [order, setOrder] = useState('recent')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  // The detail opens in a side panel only when a case is chosen
  const [detailOpen, setDetailOpen] = useState(false)
  // Dragging a case between columns (pointer events, so it works the same in every browser)
  const [drag, setDrag] = useState<DragState | null>(null)
  const [moveMessage, setMoveMessage] = useState('')
  const press = useRef<{ caseItem: CaseRecord; x: number; y: number; rect: DOMRect } | null>(null)
  const justDragged = useRef(false)

  const visibleCases = useMemo(() => {
    const normalizedQuery = searchQuery.trim().toLowerCase()

    const matches = cases.filter((caseItem) => {
      const matchesSearch =
        normalizedQuery === '' ||
        [
          caseItem.id,
          caseItem.incidentId ?? '',
          caseItem.investigationId ?? '',
          caseItem.sourceAlert,
          caseItem.assignedAnalyst,
          caseItem.attackType,
          caseItem.endpoint,
          caseItem.sourceIp,
        ].some((value) => value.toLowerCase().includes(normalizedQuery))

      const matchesSeverity =
        severityFilter === 'all' || caseItem.severity === severityFilter

      const matchesStatus =
        statusFilter === 'all' || caseItem.status === statusFilter

      return matchesSearch && matchesSeverity && matchesStatus
    })
    return order === 'oldest' ? matches.reverse() : matches
  }, [cases, searchQuery, severityFilter, statusFilter, order])

  // Reading order: Open, Investigating, then Resolved
  const columns = COLUMNS.map((column) => ({
    ...column,
    cases: visibleCases.filter((caseItem) => columnFor(caseItem) === column.key),
  }))

  // The chosen case, shown in the side panel while it is open
  const selected = detailOpen ? cases.find((caseItem) => caseItem.id === selectedId) ?? null : null
  const selectedCaseId = selected?.id
  const lastCaseRefresh = live.cases.lastSuccess
  const [historyResult, setHistoryResult] = useState<{
    id: string
    data: CaseRecord | null
    error: string | null
  } | null>(null)
  const history = historyResult?.id === selectedCaseId ? historyResult : null

  useEffect(() => {
    if (!selectedCaseId) return
    let cancelled = false
    api<ApiCase>(`/cases/${encodeURIComponent(selectedCaseId)}`).then((data) => {
      if (!cancelled) setHistoryResult({ id: selectedCaseId, data: toCaseRecord(data), error: null })
    }).catch((error: unknown) => {
      if (!cancelled) {
        setHistoryResult({
          id: selectedCaseId,
          data: null,
          error: error instanceof Error ? error.message : 'Could not load case history.',
        })
      }
    })
    return () => { cancelled = true }
  }, [selectedCaseId, lastCaseRefresh])

  const openIncidents = new Set(cases.filter((caseItem) => caseItem.status === 'Open').map(caseIncident))
  const statuses = live.incidentMetrics?.cases.by_status
  const openTotal = live.incidentMetrics?.cases.active ?? openIncidents.size
  const closedTotal = statuses
    ? (statuses.closed ?? 0) + (statuses.resolved ?? 0)
    : new Set(cases.map(caseIncident).filter((incidentId) => !openIncidents.has(incidentId))).size

  function resetFilters() {
    setSearchQuery('')
    setOrder('recent')
    setSeverityFilter('all')
    setStatusFilter('all')
  }

  function choose(caseId: string) {
    setSelectedId(caseId)
    setDetailOpen(true)
  }

  function moveCase(caseItem: CaseRecord, target: ColumnKey) {
    if (!canMove(caseItem, target)) return

    if (target === 'resolved' || caseItem.status === 'Closed') {
      toggleCaseStatus(caseItem.id)
    }
    if (target === 'investigating' && caseItem.assignedAnalyst === 'Unassigned') {
      assignCaseToMe(caseItem.id)
    }
    const label = COLUMNS.find((column) => column.key === target)?.label
    setMoveMessage(`Moved ${caseItem.id} to ${label}.`)
  }

  function columnAt(x: number, y: number): ColumnKey | null {
    const column = document.elementFromPoint(x, y)?.closest<HTMLElement>('[data-drop-column]')
    return (column?.dataset.dropColumn as ColumnKey | undefined) ?? null
  }

  function onCardPointerDown(event: ReactPointerEvent<HTMLButtonElement>, caseItem: CaseRecord) {
    justDragged.current = false
    // Mouse and pen only: on touch screens a swipe scrolls the board
    if (event.button !== 0 || event.pointerType === 'touch' || selecting || closing) return
    press.current = {
      caseItem,
      x: event.clientX,
      y: event.clientY,
      rect: event.currentTarget.getBoundingClientRect(),
    }
    event.currentTarget.setPointerCapture(event.pointerId)
  }

  function onCardPointerMove(event: ReactPointerEvent<HTMLButtonElement>) {
    const start = press.current
    if (!start) return
    if (!drag && Math.hypot(event.clientX - start.x, event.clientY - start.y) < DRAG_THRESHOLD) return

    setDrag({
      caseItem: start.caseItem,
      x: event.clientX,
      y: event.clientY,
      offsetX: start.x - start.rect.left,
      offsetY: start.y - start.rect.top,
      width: start.rect.width,
      over: columnAt(event.clientX, event.clientY),
    })
  }

  function onCardPointerUp() {
    if (drag) {
      if (drag.over) moveCase(drag.caseItem, drag.over)
      // The click that ends a drag doesn't open the case
      justDragged.current = true
    }
    press.current = null
    setDrag(null)
  }

  function onCardPointerCancel() {
    press.current = null
    setDrag(null)
  }

  // Search and links from Alerts: clear the filters, then open the case
  useSearchSelection(cases.map((caseItem) => caseItem.id), choose, resetFilters)

  const selectedActions = selected ? caseActions[selected.id] ?? [] : []

  return (
    <section className="page active" data-page="cases" data-page-name="Case Management" data-search-page>
      <div className="headline">
        <div>
          <h1>Case Management</h1>
          <p className="sub">
            {live.cases.items === null
              ? (live.cases.error ? 'Cases are unavailable.' : 'Loading cases…')
              : `${openTotal} incidents in progress, ${closedTotal} closed.`}
          </p>
        </div>
      </div>

      <div className="toolbar">
        <input
          className="field-input"
          id="casesearch"
          name="caseSearch"
          autoComplete="off"
          type="search"
          aria-label="Search cases"
          placeholder="Search cases…"
          value={searchQuery}
          onChange={(event) => setSearchQuery(event.target.value)}
        />

        <select
          className="select-input"
          id="caseseverity"
          name="severityFilter"
          autoComplete="off"
          aria-label="Filter by severity"
          value={severityFilter}
          onChange={(event) => setSeverityFilter(event.target.value)}
        >
          <option value="all">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Unrated">Unrated</option>
        </select>

        <select
          className="select-input"
          id="casestatus"
          name="statusFilter"
          autoComplete="off"
          aria-label="Filter by status"
          value={statusFilter}
          onChange={(event) => setStatusFilter(event.target.value)}
        >
          <option value="all">All Statuses</option>
          <option value="Open">Open</option>
          <option value="Closed">Closed</option>
        </select>

        <select
          className="select-input"
          aria-label="Sort cases"
          value={order}
          onChange={(event) => setOrder(event.target.value)}
        >
          <option value="recent">Most Recent</option>
          <option value="oldest">Oldest</option>
        </select>

        <button className="btn" type="button" onClick={resetFilters}>
          Reset Filters
        </button>

        {live.cases.items !== null && (
          <button className="btn" type="button" disabled={closing} onClick={() => {
            setSelecting(!selecting)
            setChecked([])
          }}>
            {selecting ? 'Clear selection' : 'Select cases to close'}
          </button>
        )}
        {selecting && (
          <button className="btn primary" type="button"
            disabled={!checked.length || closing || Boolean(live.cases.error)} onClick={() => void closeSelected()}>
            {closing ? 'Closing cases…' : `Close selected (${checked.length})`}
          </button>
        )}
        {selecting && checked.length === MAX_CASES_PER_UPDATE && (
          <span role="status">Selection limit reached ({MAX_CASES_PER_UPDATE} cases).</span>
        )}
        <span className="pill blue" id="visibleCaseCount" role="status">
          {new Set(visibleCases.map(caseIncident)).size} incidents visible
        </span>
      </div>

      {bulkMessage && <p role="status">{bulkMessage}</p>}
      <p className="visually-hidden" role="status">{moveMessage}</p>
      {live.cases.items !== null && (
        <p className="board-hint">
          Drag a case to another column to take it, close it or reopen it, or open the case to do the same with its buttons.
        </p>
      )}
      {live.cases.items !== null && <div className="list-layout">
        <div className={`board board-wide${drag ? ' is-dragging' : ''}`} aria-label="Case board">
          {columns.map((column) => {
            const droppable = drag ? canMove(drag.caseItem, column.key) : false
            const dropState = !drag
              ? ''
              : droppable
                ? drag.over === column.key ? ' drop-active' : ' drop-allowed'
                : columnFor(drag.caseItem) === column.key ? '' : ' drop-blocked'
            return (
            <section
              key={column.key}
              className={`board-column board-column-${column.key}${dropState}`}
              aria-labelledby={`column-${column.key}`}
              data-column={column.label}
              data-drop-column={column.key}
            >
              <h2 className="board-column-title" id={`column-${column.key}`}>
                <span className={`board-dot ${column.key}`} aria-hidden="true" />
                {column.label} <span className="board-count">({new Set(column.cases.map(caseIncident)).size})</span>
              </h2>

              {column.cases.length === 0 ? (
                <p className="board-empty">No matching cases</p>
              ) : (
                <ul className="board-list">
                  {column.cases.map((caseItem) => (
                    <li key={caseItem.id}>
                      {selecting && caseItem.status === 'Open' && (
                        <label className="check-row">
                          <input type="checkbox" checked={checked.includes(caseItem.id)}
                            disabled={closing || (checked.length >= MAX_CASES_PER_UPDATE && !checked.includes(caseItem.id))}
                            onChange={(event) => {
                              const selected = event.currentTarget.checked
                              setChecked((ids) => selected ? [...ids, caseItem.id] : ids.filter((id) => id !== caseItem.id))
                            }}
                          />
                          Select {caseItem.id}
                        </label>
                      )}
                      <CaseCard
                        caseItem={caseItem}
                        actions={caseActions[caseItem.id] ?? []}
                        selected={caseItem.id === selected?.id}
                        dragging={drag?.caseItem.id === caseItem.id}
                        onChoose={() => {
                          if (justDragged.current) {
                            justDragged.current = false
                            return
                          }
                          choose(caseItem.id)
                        }}
                        onPointerDown={(event) => onCardPointerDown(event, caseItem)}
                        onPointerMove={onCardPointerMove}
                        onPointerUp={onCardPointerUp}
                        onPointerCancel={onCardPointerCancel}
                      />
                    </li>
                  ))}
                </ul>
              )}
            </section>
            )
          })}
        </div>

        {drag && (
          <div
            className="case-card case-card-ghost"
            aria-hidden="true"
            style={{ left: drag.x - drag.offsetX, top: drag.y - drag.offsetY, width: drag.width }}
          >
            <span className="case-card-top">
              <span className="mono">{drag.caseItem.id}</span>
              <SeverityBadge severity={drag.caseItem.severity} />
            </span>
            <span className="case-card-title">
              {drag.caseItem.attackType} on <span className="nowrap">{drag.caseItem.endpoint}</span>
            </span>
          </div>
        )}

        {selected && (
          <ResponsiveDetail
            open={detailOpen}
            onClose={() => setDetailOpen(false)}
            labelledBy="caseDetailTitle"
            closeLabel="Close case details"
            className="case-detail"
            alwaysDrawer
          >
            <div className="workspace-head" data-case-id={selected.id}>
              <p className="case-origin">
                <span className="mono">{selected.id}</span>
                {selected.sourceAlert !== 'Not linked' && <> from{' '}
                  <Link className="mono text-inline-link" to="/app/alerts" state={linkState(selected.sourceAlert)}>
                    {selected.sourceAlert}
                  </Link>
                </>}
              </p>
              <h2 className="workspace-title" id="caseDetailTitle">
                {selected.attackType}
              </h2>
              <p className="workspace-text">{selected.summary}</p>
              {selected.incidentId && <IncidentReport key={selected.incidentId} incidentId={selected.incidentId} />}
              <div className="workspace-actions">
                <button
                  className={selected.status === 'Open' ? 'btn primary' : 'btn'}
                  type="button"
                  disabled={closing}
                  onClick={() => {
                    // Stay on this case even if closing moves it down the list
                    setSelectedId(selected.id)
                    toggleCaseStatus(selected.id)
                  }}
                >
                  {selected.status === 'Open' ? 'Close case' : 'Reopen case'}
                </button>
                {selected.status === 'Open' && (
                  selected.assignedAnalyst === currentUser ? (
                    <span className="assigned-note">Assigned to you</span>
                  ) : (
                    <button className="btn ghost" type="button" onClick={() => assignCaseToMe(selected.id)}>
                      Assign to me
                    </button>
                  )
                )}
              </div>
            </div>

            <dl className="facts case-facts">
              <div>
                <dt>Status</dt>
                <dd data-field="status">
                  <span className={`pill ${statusTone(selected.status)}`}>{selected.status}</span>
                </dd>
              </div>
              <div>
                <dt>Assigned analyst</dt>
                <dd data-field="assignedAnalyst">{selected.assignedAnalyst}</dd>
              </div>
              {selected.investigationId && (
                <div>
                  <dt>Investigation</dt>
                  <dd><span className="mono">{selected.investigationId}</span>
                    {selected.investigationAvailable === false && <span> · Investigation record unavailable</span>}
                  </dd>
                </div>
              )}
              <div>
                <dt>Source alert</dt>
                <dd className="mono" data-field="sourceAlert">{selected.sourceAlert}</dd>
              </div>
              <div>
                <dt>Severity</dt>
                <dd data-field="severity">
                  <SeverityBadge severity={selected.severity} />
                </dd>
              </div>
              <div>
                <dt>Endpoint</dt>
                <dd className="mono" data-field="endpoint">{selected.endpoint}</dd>
              </div>
              <div>
                <dt>Source IP</dt>
                <dd className="mono" data-field="sourceIp">{selected.sourceIp}</dd>
              </div>
              <div>
                <dt>Risk score</dt>
                <dd data-field="riskScore">{selected.riskScore !== null ? `${selected.riskScore} / 100` : 'Not recorded'}</dd>
              </div>
              <div>
                <dt>MITRE ATT&amp;CK</dt>
                <dd data-field="mitre">{selected.mitre}</dd>
              </div>
              <div>
                <dt>Created</dt>
                <dd data-field="createdAt">{selected.createdAt}</dd>
              </div>
              <div>
                <dt>Last updated</dt>
                <dd data-field="lastUpdated">{selected.lastUpdated}</dd>
              </div>
            </dl>

            <div className="case-columns">
              <section aria-labelledby="caseEvidenceTitle">
                <h3 className="workspace-subhead" id="caseEvidenceTitle">Collected evidence</h3>
                {history?.data ? (
                  history.data.evidence.length ? (
                    <>
                      <ul className="evidence-list case-evidence">
                        {history.data.evidence.map((item, index) => (
                          <li key={index}><EvidenceValue value={item} /></li>
                        ))}
                      </ul>
                      <TechnicalEvidence data={{ evidence: history.data.evidence }} />
                    </>
                  ) : <p>No case evidence recorded.</p>
                ) : <p role="status">{history?.error ?? 'Loading case history…'}</p>}
              </section>

              <section aria-labelledby="caseActionsTitle">
                <h3 className="workspace-subhead" id="caseActionsTitle">
                  Recommended actions{' '}
                  <span className="case-progress-text" role="status">
                    {doneCount(selectedActions)} of {selectedActions.length} done
                  </span>
                </h3>
                <ul className="case-actions">
                  {selectedActions.map((action, index) => (
                    <li key={action.label} className={action.done ? 'done' : undefined}>
                      <label className="case-action">
                        <input
                          type="checkbox"
                          name="caseAction"
                          checked={action.done}
                          // Run-linked actions follow their response run
                          disabled={Boolean(action.runId || action.approvalId)}
                          onChange={() => toggleCaseAction(selected.id, index)}
                          data-action-index={index}
                        />
                        <span className="case-action-text">
                          <span>{action.label}</span>
                          {(action.runId || action.approvalId) && (
                            <span className="case-action-run">
                              {action.done
                                ? `Done by ${action.runId}`
                                : action.runId
                                  ? `${action.runId} ${action.runResult?.toLowerCase() ?? 'pending'}; it needs a new approval`
                                  : `Waiting for approval (${action.approvalId})`}
                            </span>
                          )}
                        </span>
                      </label>
                    </li>
                  ))}
                </ul>
              </section>
            </div>

            <h3 className="workspace-subhead">Case timeline</h3>
            {history?.data && (
              <Timeline steps={caseTimeline(history.data, caseEvents)} label={`${selected.id} timeline`} />
            )}
          </ResponsiveDetail>
        )}
      </div>}
    </section>
  )
}

type CaseCardProps = {
  caseItem: CaseRecord
  actions: CaseActionState[]
  selected: boolean
  dragging: boolean
  onChoose: () => void
  onPointerDown: (event: ReactPointerEvent<HTMLButtonElement>) => void
  onPointerMove: (event: ReactPointerEvent<HTMLButtonElement>) => void
  onPointerUp: () => void
  onPointerCancel: () => void
}

function CaseCard({
  caseItem,
  actions,
  selected,
  dragging,
  onChoose,
  onPointerDown,
  onPointerMove,
  onPointerUp,
  onPointerCancel,
}: CaseCardProps) {
  const done = doneCount(actions)
  const percent = actions.length ? Math.round((done / actions.length) * 100) : 0

  return (
    <button
      type="button"
      className={dragging ? 'case-card dragging' : 'case-card'}
      aria-pressed={selected}
      aria-haspopup="dialog"
      onClick={onChoose}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerCancel}
      data-record-id={caseItem.id}
    >
      <span className="case-card-top">
        <span className="mono">{caseItem.id}</span>
        <SeverityBadge severity={caseItem.severity} />
      </span>
      <span className="case-card-title">
        {caseItem.attackType} on <span className="nowrap">{caseItem.endpoint}</span>
      </span>
      <span className="case-bar" aria-hidden="true">
        <span
          className={done === actions.length ? 'case-bar-fill complete' : 'case-bar-fill'}
          style={{ width: `${percent}%` }}
        />
      </span>
      <span className="case-card-meta">
        <span className="nowrap">{caseItem.assignedAnalyst}</span>
        <span className="nowrap case-card-progress">
          {done} of {actions.length} actions
        </span>
      </span>
      <span className="case-card-meta">
        <span>
          From <span className="mono">{caseItem.sourceAlert}</span>
        </span>
      </span>
    </button>
  )
}

export default CasesPage