import { useMemo, useState, type CSSProperties } from 'react'
import { Link } from 'react-router-dom'

import ApprovalDetails from '../components/ApprovalDetails'
import RequestAgain from '../components/RequestAgain'
import ResponsiveDetail from '../components/ResponsiveDetail'
import TableScroll from '../components/TableScroll'
import Timeline from '../components/Timeline'
import { APPROVER_LABELS } from '../data/agentPolicyData'
import {
  approvalForRun,
  executionStages,
  executionTimeline,
  responseSummary,
} from '../data/statusSummary'
import { useSearchSelection } from '../hooks/useSearchSelection'
import { useSocState } from '../hooks/useSocState'
import { useViewMode } from '../hooks/useViewMode'
import { PLAIN_ATTACK, plainPlace, type AttackGroup } from '../data/plainLanguageData'
import type { ExecutionRecord } from '../types/incidentResponseTypes'
import type { SearchNavigationState } from '../types/searchTypes'
import { statusTone } from '../utils/statusTone'

const STAGE_NAMES = ['Detected', 'Scored', 'Policy matched', 'Approved', 'Executed']

const LEGEND = [
  { state: 'done', label: 'Done' },
  { state: 'analyst', label: 'Analyst: approved by an analyst' },
  { state: 'lead', label: 'SOC lead: approved by a SOC lead' },
  { state: 'failed', label: 'Failed' },
]

// "Isolate endpoint-12", "Block IP 203.0.113.45"
function runTitle(run: ExecutionRecord) {
  return run.action === 'Isolate Host' ? `Isolate ${run.target}` : `${run.action} ${run.target}`
}

// Visual mode: what the action did, with no addresses
function plainRunTitle(run: ExecutionRecord) {
  switch (run.action) {
    case 'Block IP':
      return 'Blocked a suspicious address'
    case 'Isolate Host':
      return `Cut off ${plainPlace(run.target)} from the network`
    case 'Lock Account':
      return 'Locked an account that looked unsafe'
    default:
      return 'Collected extra information to look into'
  }
}

function RunIcon({ action }: { action: ExecutionRecord['action'] }) {
  return (
    <svg viewBox="0 0 32 32" width="28" height="28" focusable="false">
      {action === 'Block IP' && (
        <>
          <circle cx="16" cy="16" r="10" />
          <path d="M9 23L23 9" />
        </>
      )}
      {action === 'Isolate Host' && (
        <>
          <rect x="5" y="7" width="22" height="14" rx="2" />
          <path d="M3 25h26M13 21v4M19 21v4" />
        </>
      )}
      {action === 'Lock Account' && (
        <>
          <rect x="8" y="14" width="16" height="12" rx="3" />
          <path d="M11 14v-3a5 5 0 0 1 10 0v3" />
        </>
      )}
      {action === 'Capture Telemetry' && (
        <>
          <path d="M3 16s5-8 13-8 13 8 13 8-5 8-13 8S3 16 3 16z" />
          <circle cx="16" cy="16" r="4" />
        </>
      )}
    </svg>
  )
}

function IncidentResponsePage() {
  // Shared state: what ran, and the approvals behind it
  const { executions, approvals, executionFacts, tokens, alerts } = useSocState()
  const visual = useViewMode() === 'visual'
  const [searchQuery, setSearchQuery] = useState('')
  const [actionFilter, setActionFilter] = useState('all')
  const [resultFilter, setResultFilter] = useState('all')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  // Phones: the panel opens as a drawer only when a run is chosen
  const [detailOpen, setDetailOpen] = useState(false)

  const summary = responseSummary(executions, approvals)

  const visibleRuns = useMemo(() => {
    const normalizedQuery = searchQuery.trim().toLowerCase()

    return executions.filter((run) => {
      const decidedBy = approvalForRun(run, approvals)?.decidedBy
      const matchesSearch =
        normalizedQuery === '' ||
        [
          run.id,
          run.triggeringAlert,
          run.policy,
          run.action,
          run.target,
          decidedBy?.name ?? '',
          run.result,
        ].some((value) => value.toLowerCase().includes(normalizedQuery))

      const matchesAction = actionFilter === 'all' || run.action === actionFilter
      const matchesResult = resultFilter === 'all' || run.result === resultFilter

      return matchesSearch && matchesAction && matchesResult
    })
  }, [executions, approvals, searchQuery, actionFilter, resultFilter])

  // The chosen run, or else the first failed one, or else the first
  const selected =
    visibleRuns.find((run) => run.id === selectedId) ??
    visibleRuns.find((run) => run.result === 'Failed') ??
    visibleRuns[0] ??
    null

  const selectedApproval = selected ? approvalForRun(selected, approvals) : undefined

  function resetFilters() {
    setSearchQuery('')
    setActionFilter('all')
    setResultFilter('all')
  }

  function choose(runId: string) {
    setSelectedId(runId)
    setDetailOpen(true)
  }

  // Search and links from other pages: clear the filters, then select it
  useSearchSelection(
    executions.map((run) => run.id),
    setSelectedId,
    resetFilters,
  )

  const alertLink: SearchNavigationState | undefined = selected
    ? { highlight: selected.triggeringAlert }
    : undefined

  if (visual) {
    const groupOf = (run: ExecutionRecord): AttackGroup =>
      alerts.find((alert) => alert.id === run.triggeringAlert)?.attackGroup ?? 'Other'
    const approverOf = (run: ExecutionRecord) => {
      const who = approvalForRun(run, approvals)?.decidedBy?.name ?? run.approvedByName
      return who ? `Approved by ${who}.` : ''
    }
    const pick = (result: 'Completed' | 'Failed') => setResultFilter(resultFilter === result ? 'all' : result)
    const selectedGroup = selected ? groupOf(selected) : 'Other'
    const approvedBy = selected
      ? selectedApproval?.decidedBy
        ? `${selectedApproval.decidedBy.name} (${APPROVER_LABELS[selectedApproval.decidedBy.role]})`
        : selected.approvedByName
          ? `${selected.approvedByName}${selected.approvedRole ? ` (${APPROVER_LABELS[selected.approvedRole]})` : ''}`
          : 'Not on record'
      : ''

    return (
      <section className="page active" data-page="incident" data-page-name="Incident Response" data-search-page>
        <div className="headline">
          <div>
            <h1>Actions taken</h1>
            <p className="sub">
              {summary.total === 0
                ? 'AthenaSec has not needed to act yet.'
                : `${summary.succeeded} of ${summary.total} ${summary.total === 1 ? 'action' : 'actions'} worked. This is a read-only record of what AthenaSec did and why.`}
            </p>
          </div>
        </div>

        <ul className="vhome-tiles" aria-label="Actions at a glance">
          <li style={{ '--i': 0 } as CSSProperties}>
            <button
              type="button"
              className="vtile vtile-worked"
              aria-pressed={resultFilter === 'Completed'}
              onClick={() => pick('Completed')}
            >
              <strong className="vtile-value">
                {summary.succeeded}/{summary.total}
              </strong>
              <span className="vtile-label">
                {summary.fastest ? `actions worked. The quickest took ${summary.fastest.minutes} min.` : 'actions worked'}
              </span>
              <span className="vtile-action">
                {resultFilter === 'Completed' ? 'Show everything' : 'Show only these'} <span aria-hidden="true">→</span>
              </span>
            </button>
          </li>
          <li style={{ '--i': 1 } as CSSProperties}>
            <button
              type="button"
              className="vtile vtile-failed"
              aria-pressed={resultFilter === 'Failed'}
              onClick={() => pick('Failed')}
            >
              <strong className="vtile-value">{summary.failed}</strong>
              <span className="vtile-label">
                {summary.failed === 0
                  ? 'actions need a person'
                  : summary.failed === 1
                    ? 'action did not work and needs a person'
                    : 'actions did not work and need a person'}
              </span>
              <span className="vtile-action">
                {resultFilter === 'Failed' ? 'Show everything' : 'Show only these'} <span aria-hidden="true">→</span>
              </span>
            </button>
          </li>
          <li style={{ '--i': 2 } as CSSProperties}>
            <div className="vtile vtile-waiting">
              <strong className="vtile-value">{summary.awaiting}</strong>
              <span className="vtile-label">
                {summary.awaiting === 1 ? 'suggestion is waiting for a person to approve it' : 'suggestions are waiting for a person to approve them'}
              </span>
            </div>
          </li>
        </ul>

        <div className="toolbar vruns-tools">
          <input
            className="field-input"
            type="search"
            name="runSearch"
            autoComplete="off"
            aria-label="Search actions"
            placeholder="Search actions…"
            value={searchQuery}
            onChange={(event) => setSearchQuery(event.target.value)}
          />
          <select
            className="select-input"
            name="actionFilter"
            autoComplete="off"
            aria-label="Filter by kind of action"
            value={actionFilter}
            onChange={(event) => setActionFilter(event.target.value)}
          >
            <option value="all">Any kind of action</option>
            <option value="Block IP">Blocking an address</option>
            <option value="Isolate Host">Cutting off a device</option>
            <option value="Lock Account">Locking an account</option>
            <option value="Capture Telemetry">Collecting information</option>
          </select>
          <button className="btn" type="button" onClick={resetFilters}>
            Show all
          </button>
          <span className="pill blue" role="status">
            {visibleRuns.length} showing
          </span>
        </div>

        <div className="split-layout">
          <section className="vruns" aria-labelledby="pipelineTitle">
            <h2 className="vruns-heading" id="pipelineTitle">What did AthenaSec do?</h2>
            {visibleRuns.length === 0 ? (
              <div className="empty">
                <p>No actions match what you searched for.</p>
                <button className="btn primary" type="button" onClick={resetFilters}>
                  Show all
                </button>
              </div>
            ) : (
              <ul className="vcards">
                {visibleRuns.map((run) => {
                  const group = groupOf(run)
                  const failed = run.result === 'Failed'
                  return (
                    <li key={run.id}>
                      <article
                        className={`vcard${failed ? ' failed' : ''}${run.id === selected?.id ? ' selected' : ''}`}
                        data-record-id={run.id}
                      >
                        <span className="vcard-icon" aria-hidden="true">
                          <RunIcon action={run.action} />
                        </span>
                        <div className="vcard-text">
                          <h3>{plainRunTitle(run)}</h3>
                          <p>
                            {PLAIN_ATTACK[group].short}. Took {run.duration}. {approverOf(run)}
                          </p>
                        </div>
                        <span className={`plain-sev ${statusTone(run.result)}`}>
                          {failed ? 'Needs a person' : 'It worked'}
                        </span>
                        <button
                          type="button"
                          className="btn primary"
                          aria-pressed={run.id === selected?.id}
                          onClick={() => choose(run.id)}
                        >
                          See what happened
                        </button>
                      </article>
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
              labelledBy="runPanelTitle"
              closeLabel="Close action details"
              className="run-panel"
            >
              <div className="workspace-head vrun-head" data-workspace-id={selected.id}>
                <span className="vcard-icon" aria-hidden="true">
                  <RunIcon action={selected.action} />
                </span>
                <h2 className="workspace-title" id="runPanelTitle">
                  {plainRunTitle(selected)}
                </h2>
                <p>
                  <span className={`plain-sev ${statusTone(selected.result)}`}>
                    {selected.result === 'Failed' ? 'Needs a person' : 'It worked'}
                  </span>
                </p>
                <p className="workspace-text">
                  It was a reaction to this: {PLAIN_ATTACK[selectedGroup].headline.toLowerCase()}.
                </p>
                <p className="workspace-text">
                  {selected.result === 'Failed'
                    ? `It did not work. ${selected.failureReason}`
                    : `It worked and took ${selected.duration}.`}
                </p>
                <p className="workspace-text">
                  {approvedBy === 'Not on record' ? 'Nobody is on record as approving it.' : `Approved by ${approvedBy}.`}
                </p>
                <div className="workspace-actions">
                  <Link className="btn ghost" to="/app/alerts" state={alertLink}>
                    See the threat
                  </Link>
                </div>
              </div>

              <RequestAgain
                run={selected}
                alertOpen={alerts.find((alert) => alert.id === selected.triggeringAlert)?.status === 'Open'}
              />

              <details className="vmore">
                <summary>More details</summary>
                <h3 className="workspace-subhead">What happened</h3>
                <p className="workspace-text" data-field="happened">{selected.happened}</p>
                <h3 className="workspace-subhead">Why it was malicious</h3>
                <p className="workspace-text" data-field="classified">{selected.classified}</p>
                <h3 className="workspace-subhead">Why AthenaSec acted</h3>
                <p className="workspace-text" data-field="responseReason">{selected.responseReason}</p>

                <dl className="facts run-facts">
                  <div>
                    <dt>Run</dt>
                    <dd className="mono">{selected.id}</dd>
                  </div>
                  <div>
                    <dt>Triggering alert</dt>
                    <dd className="mono" data-field="triggeringAlert">{selected.triggeringAlert}</dd>
                  </div>
                  <div>
                    <dt>Action</dt>
                    <dd data-field="action">{selected.action}</dd>
                  </div>
                  <div>
                    <dt>Target</dt>
                    <dd className="mono" data-field="target">{selected.target}</dd>
                  </div>
                  <div>
                    <dt>Policy</dt>
                    <dd data-field="policy">{selected.policy}</dd>
                  </div>
                  <div>
                    <dt>Approved by</dt>
                    <dd data-field="approvedBy">{approvedBy}</dd>
                  </div>
                  <div>
                    <dt>Result</dt>
                    <dd data-field="result">
                      <span className={`pill ${statusTone(selected.result)}`}>{selected.result}</span>
                    </dd>
                  </div>
                  <div>
                    <dt>Start time</dt>
                    <dd className="mono" data-field="startTime">{selected.startTime}</dd>
                  </div>
                  <div>
                    <dt>End time</dt>
                    <dd className="mono" data-field="endTime">{selected.endTime}</dd>
                  </div>
                  <div>
                    <dt>Duration</dt>
                    <dd data-field="duration">{selected.duration}</dd>
                  </div>
                  <div>
                    <dt>Rollback status</dt>
                    <dd data-field="rollbackStatus">{selected.rollbackStatus}</dd>
                  </div>
                  <div>
                    <dt>Failure reason</dt>
                    <dd data-field="failureReason">{selected.failureReason}</dd>
                  </div>
                </dl>

                {selectedApproval && (
                  <section aria-label="Approval record">
                    <h3 className="workspace-subhead">Approval record</h3>
                    <ApprovalDetails
                      approval={selectedApproval}
                      token={tokens.find((token) => token.id === selectedApproval.tokenId)}
                      facts={executionFacts.find((facts) => facts.approvalId === selectedApproval.id)}
                      failed={selected.result === 'Failed'}
                    />
                  </section>
                )}

                <h3 className="workspace-subhead">Supporting evidence</h3>
                <ul className="evidence-list run-evidence" data-field="evidence">
                  {selected.evidence.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
                <h3 className="workspace-subhead">Timeline</h3>
                <Timeline steps={executionTimeline(selected)} label={`${selected.id} timeline`} />
              </details>
            </ResponsiveDetail>
          )}
        </div>
      </section>
    )
  }

  return (
    <section
      className="page active"
      data-page="incident"
      data-page-name="Incident Response"
      data-search-page
    >
      <div className="headline">
        <div>
          <h1>Incident Response</h1>
          <p className="sub">
            Every action AthenaSec took, why it took it, and whether it worked.
            Records are read-only.
          </p>
        </div>
      </div>

      <section className="response-summary" aria-label="Response summary">
        <div data-figure="succeeded">
          <strong>
            {summary.succeeded} of {summary.total}
          </strong>
          <span>responses succeeded</span>
        </div>
        <div data-figure="fastest">
          <strong>{summary.fastest ? `${summary.fastest.minutes} min` : 'None'}</strong>
          <span>
            fastest containment
            {summary.fastest && (
              <>
                , <span className="mono">{summary.fastest.runId}</span>
              </>
            )}
          </span>
        </div>
        <div data-figure="approval">
          <strong>{summary.approvedByAnalyst + summary.approvedByLead}</strong>
          <span>
            approved by a person ({summary.approvedByLead} SOC lead, {summary.approvedByAnalyst} analyst),{' '}
            {summary.awaiting} awaiting approval
          </span>
        </div>
        <div data-figure="failed" className={summary.failed > 0 ? 'attention' : undefined}>
          <strong>{summary.failed}</strong>
          <span>{summary.failed > 0 ? 'failed and needs a person' : 'failed runs'}</span>
        </div>
      </section>

      <div className="toolbar">
        <input
          className="field-input"
          type="search"
          name="runSearch"
          autoComplete="off"
          aria-label="Search executions, alerts, policies, or targets"
          placeholder="Search runs, alerts, targets…"
          value={searchQuery}
          onChange={(event) => setSearchQuery(event.target.value)}
        />

        <select
          className="select-input"
          name="actionFilter"
          autoComplete="off"
          aria-label="Filter by action"
          value={actionFilter}
          onChange={(event) => setActionFilter(event.target.value)}
        >
          <option value="all">All Actions</option>
          <option value="Block IP">Block IP</option>
          <option value="Isolate Host">Isolate Host</option>
          <option value="Lock Account">Lock Account</option>
          <option value="Capture Telemetry">Capture Telemetry</option>
        </select>

        <select
          className="select-input"
          name="resultFilter"
          autoComplete="off"
          aria-label="Filter by result"
          value={resultFilter}
          onChange={(event) => setResultFilter(event.target.value)}
        >
          <option value="all">All Results</option>
          <option value="Completed">Completed</option>
          <option value="Failed">Failed</option>
        </select>

        <button className="btn" type="button" onClick={resetFilters}>
          Reset Filters
        </button>

        <span className="pill blue" role="status">
          {visibleRuns.length} visible
        </span>
      </div>

      <section className="card pipeline" aria-labelledby="pipelineTitle">
        <div className="pipeline-head">
          <h2 id="pipelineTitle">Response pipeline</h2>
          <p className="pipeline-hint">Each row is one run. Select one to see the reasoning.</p>
          <ul className="stage-legend" aria-label="Stage key">
            {LEGEND.map((item) => (
              <li key={item.state}>
                <span className={`stage-dot ${item.state}`} aria-hidden="true" />
                {item.label}
              </li>
            ))}
          </ul>
        </div>

        {visibleRuns.length === 0 ? (
          <div className="empty">
            <p>No response runs match the current search and filters.</p>
            <button className="btn primary" type="button" onClick={resetFilters}>
              Clear Filters
            </button>
          </div>
        ) : (
          <TableScroll label="Response pipeline">
            <div className="pipeline-grid">
              <div className="pipeline-columns" aria-hidden="true">
                <span>Run</span>
                {STAGE_NAMES.map((name) => (
                  <span key={name}>{name}</span>
                ))}
                <span className="pipeline-result-col">Result</span>
              </div>

              <ul className="pipeline-list">
                {visibleRuns.map((run) => (
                  <li key={run.id}>
                    <button
                      type="button"
                      className={`run-row${run.result === 'Failed' ? ' failed' : ''}`}
                      aria-pressed={run.id === selected?.id}
                      onClick={() => choose(run.id)}
                      data-record-id={run.id}
                    >
                      {/* The {' '} spaces keep the button's accessible name readable;
                          the grid doesn't render them */}
                      <span className="run-name">
                        <span className="run-title">{runTitle(run)}</span>{' '}
                        <span className="run-meta mono">
                          {run.id} for {run.triggeringAlert}
                        </span>
                      </span>{' '}

                      {executionStages(run, approvalForRun(run, approvals)).map((stage, index) => (
                        <span
                          key={stage.name}
                          className={`run-stage ${stage.state}`}
                          data-stage={stage.name}
                          data-state={stage.state}
                        >
                          <span className="visually-hidden">{stage.name}: </span>
                          <span className="stage-track" aria-hidden="true">
                            <span className={`stage-dot ${stage.state}`} />
                            {index < STAGE_NAMES.length - 1 && <span className="stage-line" />}
                          </span>
                          <span className="stage-label">{stage.label}</span>{' '}
                        </span>
                      ))}

                      <span className={`run-result path-status ${statusTone(run.result)}`}>
                        <span className="visually-hidden">Result: </span>
                        {run.result}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          </TableScroll>
        )}
      </section>

      {selected && (
        <ResponsiveDetail
          open={detailOpen}
          onClose={() => setDetailOpen(false)}
          labelledBy="runPanelTitle"
          closeLabel="Close response details"
          className="run-panel"
        >
          <div className="workspace-head" data-workspace-id={selected.id}>
            <div className="dash-path-meta">
              <span className="mono">{selected.id}</span>
              <span className={`path-status ${statusTone(selected.result)}`}>
                {selected.result}
              </span>
            </div>
            <h2 className="workspace-title" id="runPanelTitle">
              {runTitle(selected)}
            </h2>
            <div className="workspace-actions">
              <Link className="btn ghost" to="/app/alerts" state={alertLink}>
                View {selected.triggeringAlert}
              </Link>
            </div>
          </div>

          <dl className="facts run-facts">
            <div>
              <dt>Triggering alert</dt>
              <dd className="mono" data-field="triggeringAlert">{selected.triggeringAlert}</dd>
            </div>
            <div>
              <dt>Action</dt>
              <dd data-field="action">{selected.action}</dd>
            </div>
            <div>
              <dt>Target</dt>
              <dd className="mono" data-field="target">{selected.target}</dd>
            </div>
            <div>
              <dt>Policy</dt>
              <dd data-field="policy">{selected.policy}</dd>
            </div>
            <div>
              <dt>Approved by</dt>
              <dd data-field="approvedBy">
                {selectedApproval?.decidedBy
                  ? `${selectedApproval.decidedBy.name} (${APPROVER_LABELS[selectedApproval.decidedBy.role]})`
                  : selected.approvedByName
                    ? `${selected.approvedByName}${selected.approvedRole ? ` (${APPROVER_LABELS[selected.approvedRole]})` : ''}`
                    : 'Not on record'}
              </dd>
            </div>
            <div>
              <dt>Result</dt>
              <dd data-field="result">
                <span className={`pill ${statusTone(selected.result)}`}>{selected.result}</span>
              </dd>
            </div>
            <div>
              <dt>Start time</dt>
              <dd className="mono" data-field="startTime">{selected.startTime}</dd>
            </div>
            <div>
              <dt>End time</dt>
              <dd className="mono" data-field="endTime">{selected.endTime}</dd>
            </div>
            <div>
              <dt>Duration</dt>
              <dd data-field="duration">{selected.duration}</dd>
            </div>
            <div>
              <dt>Rollback status</dt>
              <dd data-field="rollbackStatus">{selected.rollbackStatus}</dd>
            </div>
            <div>
              <dt>Failure reason</dt>
              <dd data-field="failureReason">{selected.failureReason}</dd>
            </div>
          </dl>

          <RequestAgain
            run={selected}
            alertOpen={alerts.find((alert) => alert.id === selected.triggeringAlert)?.status === 'Open'}
          />

          {selectedApproval && (
            <section aria-label="Approval record">
              <h3 className="workspace-subhead">Approval record</h3>
              <ApprovalDetails
                approval={selectedApproval}
                token={tokens.find((token) => token.id === selectedApproval.tokenId)}
                facts={executionFacts.find((facts) => facts.approvalId === selectedApproval.id)}
                failed={selected.result === 'Failed'}
              />
            </section>
          )}

          <div className="run-columns">
            <section aria-label="Reasoning">
              <h3 className="workspace-subhead">What happened</h3>
              <p className="workspace-text" data-field="happened">{selected.happened}</p>
              <h3 className="workspace-subhead">Why it was malicious</h3>
              <p className="workspace-text" data-field="classified">{selected.classified}</p>
              <h3 className="workspace-subhead">Why AthenaSec acted</h3>
              <p className="workspace-text" data-field="responseReason">{selected.responseReason}</p>
            </section>

            <section aria-label="Evidence and timeline">
              <h3 className="workspace-subhead">Supporting evidence</h3>
              <ul className="evidence-list run-evidence" data-field="evidence">
                {selected.evidence.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <h3 className="workspace-subhead">Timeline</h3>
              <Timeline steps={executionTimeline(selected)} label={`${selected.id} timeline`} />
            </section>
          </div>
        </ResponsiveDetail>
      )}
    </section>
  )
}

export default IncidentResponsePage
