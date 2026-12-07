import EnrolledResponses from './EnrolledResponses'
import { useCallback, useEffect, useRef, useState } from 'react'

import { friendlyTime } from '../api/adapters'
import type { ApiApproval, ApiApprovalAction } from '../api/apiTypes'
import { ApiError, api } from '../api/client'
import { useLiveData } from '../api/liveDataContext'
import { useSearchSelection } from '../hooks/useSearchSelection'
import { statusTone } from '../utils/statusTone'

import ResponsiveDetail from './ResponsiveDetail'
import Segmented from './Segmented'

/*
  Approvals in live mode: the backend's pending and decided requests
  (GET /api/v1/approvals), what each one asks for (GET .../action), and the
  decision (POST .../decision). Nothing runs until a person approves it.
*/

type QueueView = 'waiting' | 'decided' | 'endpoint'

const ACTION_NAMES: Record<string, string> = {
  block_ip: 'Block IP',
  lock_account: 'Lock account',
  capture_telemetry: 'Capture telemetry',
}

const STATUS_WORDS: Record<ApiApproval['status'], string> = {
  PENDING: 'Waiting',
  APPROVED: 'Approved',
  REJECTED: 'Rejected',
  EXPIRED: 'Timed out',
  CANCELLED: 'Cancelled',
}

function text(value: unknown) {
  return typeof value === 'string' && value.trim() ? value : undefined
}

function title(detail: ApiApprovalAction | undefined) {
  const action = detail?.proposed_action

  if (!text(action?.action_type) || !text(action?.target)) {
    return 'Action details unavailable'
  }

  const actionType = text(action?.action_type) ?? ''
  const name = ACTION_NAMES[actionType] ?? actionType.replaceAll('_', ' ')
  const minutes = action?.parameters?.duration_minutes

  return `${name} ${action?.target}${typeof minutes === 'number' ? ` for ${minutes} min` : ''}`
}

function timeLeft(expiresAt: string | null, now: number) {
  if (!expiresAt) {
    return 'no deadline'
  }

  const seconds = Math.ceil((Date.parse(expiresAt) - now) / 1000)
  if (!Number.isFinite(seconds)) return 'deadline unavailable'
  if (seconds <= 0) return 'decision window closed'
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s left to decide`
}

function LiveApprovals({ administrator = false }: { administrator?: boolean }) {
  const { refresh: refreshEverything, approvals: approvalData } = useLiveData()
  const { items: approvals, error: loadError } = approvalData
  const [detail, setDetail] = useState<{ id: string; action?: ApiApprovalAction; error?: string } | null>(null)
  const [view, setView] = useState<QueueView>('waiting')
  const [search, setSearch] = useState('')
  const [order, setOrder] = useState('recent')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)
  const [reason, setReason] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const decisionInProgress = useRef(false)
  const [now, setNow] = useState(Date.now)

  useEffect(() => {
    if (view !== 'waiting') return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [view])

  // Bumped after a decision to load the list again straight away
  const [reloadKey, setReloadKey] = useState(0)
  const reload = useCallback(() => setReloadKey((value) => value + 1), [])

  const waiting = (approvals ?? []).filter((item) => item.status === 'PENDING')
  const decided = (approvals ?? []).filter((item) => item.status !== 'PENDING')
  const query = search.trim().toLowerCase()
  const visible = (view === 'waiting' ? waiting : decided).filter((item) =>
    [item.approval_id, item.incident_id, item.proposed_action_id, item.requested_by, item.decided_by]
      .some((value) => value?.toLowerCase().includes(query)),
  )
  if (order === 'oldest') visible.reverse()
  const selected = visible.find((item) => item.approval_id === selectedId) ?? visible[0]
  const activeId = selected?.approval_id
  const selectedResult = detail?.id === activeId ? detail : null
  const selectedDetail = selectedResult?.action

  const deadline = selected?.expires_at ? Date.parse(selected.expires_at) : NaN
  const decisionWindowClosed = Number.isFinite(deadline) && deadline <= now
  const canApprove = Boolean(
    !decisionWindowClosed &&
    (selectedDetail?.proposed_action?.action_type !== 'lock_account' || administrator) &&
    text(selectedDetail?.proposed_action?.action_type) &&
    text(selectedDetail?.proposed_action?.target) &&
    selectedDetail?.policy_decision?.outcome === 'APPROVAL_REQUIRED',
  )

  useSearchSelection((approvals ?? []).map((item) => item.approval_id), setSelectedId, (id) => {
    setSearch('')
    setView(waiting.some((item) => item.approval_id === id) ? 'waiting' : 'decided')
  })

  useEffect(() => {
    if (!activeId) return
    let cancelled = false
    api<ApiApprovalAction>(`/approvals/${encodeURIComponent(activeId)}/action`)
      .then((action) => {
        if (!cancelled) setDetail({ id: activeId, action })
      })
      .catch((error: unknown) => {
        if (!cancelled) setDetail({
          id: activeId, error: error instanceof Error ? error.message : 'Action details unavailable.',
        })
      })
    return () => { cancelled = true }
  }, [activeId, reloadKey])

  function choose(id: string) {
    setSelectedId(id)
    setDetailOpen(true)
    setReason('')
    setMessage('')
  }

  async function decide(decision: 'APPROVED' | 'REJECTED') {
    if (!selected || decisionInProgress.current || loadError
        || (Number.isFinite(deadline) && deadline <= Date.now())
        || (decision === 'APPROVED' && !canApprove)) {
      return
    }

    if (!reason.trim()) {
      setMessage('Give a reason for your decision.')
      return
    }

    decisionInProgress.current = true
    setBusy(true)

    try {
      const result = await api<ApiApproval>(`/approvals/${encodeURIComponent(selected.approval_id)}/decision`, {
        method: 'POST',
        body: { decision, reason: reason.trim() },
      })
      setMessage(`Decision recorded: ${STATUS_WORDS[result.status]}. Check Incident Response for execution status.`)
      setReason('')
      setView('decided')
      setSelectedId(selected.approval_id)
      reload()
      refreshEverything()
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        setMessage('Someone already decided this request, or the action changed. The list has been refreshed.')
        reload()
        refreshEverything()
      } else if (error instanceof ApiError && error.status === 403) {
        setMessage('Your account is not allowed to decide approval requests.')
      } else {
        setMessage(error instanceof Error ? error.message : 'The decision was not saved.')
      }
    } finally {
      decisionInProgress.current = false
      setBusy(false)
    }
  }

  return (
    <section className="page active" data-page="approvals" data-page-name="Approvals" data-search-page>
      <div className="headline">
        <div>
          <h1>Approvals</h1>
          <p className="sub" id="approvalsSummary">
            {approvals === null
              ? (loadError ? 'Approval requests are unavailable.' : 'Loading requests…')
              : waiting.length === 0
                ? 'No request is waiting for a decision.'
                : `${waiting.length} ${waiting.length === 1 ? 'request is' : 'requests are'} waiting for a decision.`}{' '}
            Nothing runs until a person approves it.
          </p>
        </div>

        <Segmented
          label="Show requests"
          options={[
            { value: 'waiting', label: 'Needs decision', count: waiting.length },
            { value: 'decided', label: 'Decided', count: decided.length },
            { value: 'endpoint', label: 'Endpoint responses' },
          ]}
          value={view}
          onChange={(next) => {
            setView(next)
            setSelectedId(null)
          }}
        />
      </div>

      {view === "endpoint" ? <EnrolledResponses administrator={administrator} /> : <>
      <div className="toolbar">
        <input
          className="field-input"
          type="search"
          aria-label="Search approvals"
          placeholder="Search approvals…"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
        <select
          className="select-input"
          aria-label="Sort approvals"
          value={order}
          onChange={(event) => setOrder(event.target.value)}
        >
          <option value="recent">Most Recent</option>
          <option value="oldest">Oldest</option>
        </select>
        {approvals !== null && <span className="pill blue" role="status">{visible.length} visible</span>}
      </div>

      {loadError && <p className="notice">{loadError}</p>}

      <div className="split-layout">
        <section className="card queue" aria-label="Approval requests">
          {visible.length === 0 ? (
            <div className="empty">
              <p>{approvals === null ? (loadError || 'Loading requests…')
                : query ? 'No request matches the search.'
                  : view === 'waiting' ? 'No request is waiting.' : 'No request has been decided yet.'}</p>
            </div>
          ) : (
            <ul className="queue-list">
              {visible.map((approval) => {
                const word = STATUS_WORDS[approval.status] ?? 'Status unavailable'

                return (
                  <li key={approval.approval_id} className="approval-row">
                    <button
                      type="button"
                      className="queue-item"
                      aria-pressed={approval.approval_id === selected?.approval_id}
                      onClick={() => choose(approval.approval_id)}
                      data-record-id={approval.approval_id}
                    >
                      <span className="queue-text">
                        <span className="queue-title">
                          <span className="queue-name">{approval.approval_id}</span>
                        </span>
                        <span className="queue-route mono">{approval.incident_id}</span>
                        <span className="queue-meta">
                          Requested {friendlyTime(approval.requested_at)} by {approval.requested_by}
                        </span>
                        <span className="queue-outcome">
                          {approval.status === 'PENDING'
                            ? timeLeft(approval.expires_at, now)
                            : `${word} ${friendlyTime(approval.decided_at)}${approval.decided_by ? ` by ${approval.decided_by}` : ''}`}
                        </span>
                      </span>
                      <span className={`queue-state path-status ${statusTone(word)}`}>{word}</span>
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </section>

        {selected && (
          <ResponsiveDetail
            open={detailOpen}
            onClose={() => setDetailOpen(false)}
            labelledBy="approvalTitle"
            closeLabel="Close request details"
            className="workspace"
          >
            <div className="workspace-head" data-workspace-id={selected.approval_id}>
              <div className="dash-path-meta">
                <span className="mono">{selected.approval_id}</span>
                <span className={`path-status ${statusTone(STATUS_WORDS[selected.status])}`}>
                  {STATUS_WORDS[selected.status] ?? 'Status unavailable'}
                </span>
              </div>
              <h2 className="workspace-title" id="approvalTitle">
                {selectedResult ? title(selectedDetail) : 'Loading action details…'}
              </h2>
              <p className="dash-path-route mono">{selected.incident_id}</p>
            </div>

            {selectedResult?.error && <p role="status">{selectedResult.error}</p>}
            <h3 className="workspace-subhead">Why the agent asked</h3>
            <ul className="evidence-list">
              {selectedDetail?.proposed_action && (
                <li>
                  <span className="evidence-tag response">Agent</span>
                  <span>{text(selectedDetail.proposed_action.reason) ?? 'Action reason unavailable.'}</span>
                </li>
              )}
              {selectedDetail?.policy_decision && (
                <li>
                  <span className="evidence-tag policy">Policy</span>
                  <span>{text(selectedDetail.policy_decision.reason) ?? 'Policy reason unavailable.'}</span>
                </li>
              )}
              {selectedDetail?.proposed_action && (
                <li>
                  <span className="evidence-tag response">Undo</span>
                  <span>
                    {selectedDetail.proposed_action.reversible
                      ? 'Reversible: the action can be rolled back.'
                      : selectedDetail.proposed_action.reversible === false ? 'Not reversible.' : 'Reversibility unavailable.'}
                  </span>
                </li>
              )}
            </ul>

            {selectedDetail && (
              <details>
                <summary>Technical evidence</summary>
                <pre>{JSON.stringify(selectedDetail, null, 2)}</pre>
              </details>
            )}

            {selected.status === 'PENDING' ? (
              <form
                className="approval-form"
                onSubmit={(event) => {
                  event.preventDefault()
                  decide('APPROVED')
                }}
                noValidate
              >
                <fieldset>
                  <legend className="workspace-subhead first">Your decision</legend>
                  <div className="approval-field">
                    <label className="form-label" htmlFor={`reason-${selected.approval_id}`}>
                      Reason (required)
                    </label>
                    <textarea
                      className="textarea-input"
                      id={`reason-${selected.approval_id}`}
                      name="reason"
                      autoComplete="off"
                      rows={3}
                      value={reason}
                      onChange={(event) => setReason(event.target.value)}
                      placeholder="Why this should or should not run…"
                    />
                  </div>
                  <div className="workspace-actions">
                    <button className="btn primary" type="submit" disabled={busy || Boolean(loadError) || !canApprove}>
                      Approve
                    </button>
                    <button className="btn" type="button" disabled={busy || Boolean(loadError)} onClick={() => decide('REJECTED')}>
                      Reject
                    </button>
                  </div>
                </fieldset>
                <p className="approval-message" role="status">
                  {message}
                </p>
              </form>
            ) : (
              <>
                <h3 className="workspace-subhead">Decision</h3>
                <p>
                  {STATUS_WORDS[selected.status] ?? 'Status unavailable'} {friendlyTime(selected.decided_at)}
                  {selected.decided_by ? ` by ${selected.decided_by}` : ''}.
                  {selected.decision_reason ? ` Reason: ${selected.decision_reason}` : ''}
                </p>
                {message && (
                  <p className="approval-message" role="status">
                    {message}
                  </p>
                )}
              </>
            )}
          </ResponsiveDetail>
        )}
      </div>
      </>}
    </section>
  )
}

export default LiveApprovals
