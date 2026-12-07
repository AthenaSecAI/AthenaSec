import { useEffect, useRef, useState } from 'react'
import { api } from '../api/client'
import type { ApiResponseRun } from '../api/apiTypes'
import SeverityBadge from './SeverityBadge'

type Section = 'overview' | 'evidence' | 'response'
type Investigation = Record<string, unknown>
type EnrolledEndpointStatus = {
  status: string
  note: string
  result: unknown
  can_restore: boolean
}

type ResponseProposal = {
  endpoint_status?: EnrolledEndpointStatus | null
  proposed_action_id: string
  action_type: string
  target: string
  proposed_at: string
  policy_id: string | null
  policy_version: number | null
  policy_outcome: ApiResponseRun['policy_outcome']
  policy_reason: string | null
  approval_status: ApiResponseRun['approval_status']
  dispatch_note: string | null
  dispatch_status?: string | null
}
type InvestigationResponses = { items: ApiResponseRun[]; proposals: ResponseProposal[] }

function label(key: string) {
  const text = key.replaceAll('_', ' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

function structuredValue(value: unknown) {
  if (typeof value !== 'string' || value.length > 250_000) return value
  const prefix = value.trimStart()[0]
  if (prefix !== '[' && prefix !== '{') return value
  try {
    return JSON.parse(value) as unknown
  } catch {
    return value
  }
}

export function EvidenceValue({ value: input, depth = 0 }: { value: unknown; depth?: number }) {
  const value = structuredValue(input)
  if (value == null || value === '') return <>Not recorded</>
  if (typeof value === 'boolean') return <>{value ? 'Yes' : 'No'}</>
  if (typeof value !== 'object') return <>{String(value)}</>
  if (depth >= 8) return <>See technical evidence for nested fields.</>

  if (Array.isArray(value)) {
    if (!value.length) return <>No entries recorded</>
    return (
      <ul>
        {value.map((item, index) => (
          <li key={index}><EvidenceValue value={item} depth={depth + 1} /></li>
        ))}
      </ul>
    )
  }

  const fields = Object.entries(value)
  if (!fields.length) return <>No fields recorded</>
  return (
    <dl>
      {fields.map(([key, field]) => (
        <div key={key}>
          <dt><strong>{label(key)}</strong></dt>
          <dd><EvidenceValue value={field} depth={depth + 1} /></dd>
        </div>
      ))}
    </dl>
  )
}

/*
  One section of the investigation, closed until it is clicked. The whole
  row is the click target, so it is easy to hit with the mouse. The browser
  keeps each section open or closed while the data refreshes.
*/
function Detail({ title, value }: { title: string; value: unknown }) {
  return (
    <details className="info-toggle">
      <summary>{title}</summary>
      <div className="info-toggle-body workspace-text">
        <EvidenceValue value={value} />
      </div>
    </details>
  )
}

/*
  Sections stacked in one bordered box, like the facts table above them.
  The "Expand all" button above the box opens every section in it at once
  (and "Collapse all" closes them). It follows sections opened one by one
  too, so its label always says what a click will do. Nested boxes, like the
  one inside the incident report, have no button of their own.
*/
function Toggles({ children, nested = false }: { children: React.ReactNode; nested?: boolean }) {
  const boxRef = useRef<HTMLDivElement>(null)
  const [allOpen, setAllOpen] = useState(false)

  function sections() {
    return Array.from(boxRef.current?.querySelectorAll<HTMLDetailsElement>(':scope > details') ?? [])
  }

  useEffect(() => {
    const box = boxRef.current
    if (!box || nested) return
    // "toggle" doesn't bubble, so listen while it travels down to each section
    const update = () => {
      const list = Array.from(box.querySelectorAll<HTMLDetailsElement>(':scope > details'))
      setAllOpen(list.length > 0 && list.every((section) => section.open))
    }
    box.addEventListener('toggle', update, true)
    return () => box.removeEventListener('toggle', update, true)
  }, [nested])

  function toggleAll() {
    const open = !allOpen
    sections().forEach((section) => {
      section.open = open
    })
    setAllOpen(open)
  }

  return (
    <>
      {!nested && (
        <div className="info-toggles-bar">
          <button className="btn small ghost" type="button" aria-expanded={allOpen} onClick={toggleAll}>
            {allOpen ? 'Collapse all' : 'Expand all'}
          </button>
        </div>
      )}
      <div className="info-toggles" ref={boxRef}>{children}</div>
    </>
  )
}

// The fields of the AI analysis shown in the summary table; the rest go in sections below it
const ANALYSIS_HEADLINE = ['classification', 'confidence', 'severity_assessment', 'summary']

function readable(value: unknown) {
  if (value == null || value === '') return 'Not recorded'
  if (typeof value !== 'string') return String(value)
  return label(value)
}

function confidenceText(value: unknown) {
  const number = typeof value === 'string' ? Number(value) : value
  if (typeof number !== 'number' || Number.isNaN(number)) return readable(value)
  // The model reports 0 to 1; show it as a percentage
  return number <= 1 ? `${(number * 100).toFixed(1)}%` : `${number.toFixed(1)}%`
}

function AnalysisSummary({ analysis }: { analysis: Record<string, unknown> }) {
  const severity = analysis.severity_assessment
  return (
    <dl className="facts analysis-facts" data-field="analysis">
      <div>
        <dt>Classification</dt>
        <dd>{readable(analysis.classification)}</dd>
      </div>
      <div>
        <dt>Confidence score</dt>
        <dd>{confidenceText(analysis.confidence)}</dd>
      </div>
      <div>
        <dt>Severity assessment</dt>
        <dd>
          {typeof severity === 'string' && severity
            ? <SeverityBadge severity={label(severity)} />
            : readable(severity)}
        </dd>
      </div>
      <div className="facts-wide">
        <dt>Summary</dt>
        <dd>{analysis.summary == null || analysis.summary === '' ? 'Not recorded' : String(analysis.summary)}</dd>
      </div>
    </dl>
  )
}

const restorationLabels = {
  active: 'Containment active',
  pending: 'Restoration pending',
  in_progress: 'Restoration in progress',
  restored: 'Restored — independently verified',
  failed: 'Restoration failed',
  unverified: 'Restoration unverified',
}

function executionStatus(run: ApiResponseRun) {
  if (run.recovery_outcome === 'unknown') return 'Execution outcome unknown'
  if (run.status === 'blocked') return 'Execution withheld'
  if (run.status === 'failed' || run.result?.status === 'failed') return 'Execution failed'
  if (run.verification?.status === 'SUCCESS') return 'Independently verified'
  if (run.verification?.status === 'FAILED') return 'Independent verification failed'
  if (run.result?.status === 'completed') return 'Execution reported — verification pending or unavailable'
  if (run.status === 'planned') return 'Awaiting execution'
  if (run.status === 'started') return 'Executing'
  return 'No execution result recorded'
}

function responseDetails(run: ApiResponseRun) {
  const state = run.restoration_status
  const result = {
    response_action_id: run.response_action_id,
    policy_id: run.policy_id,
    policy_version: run.action_policy_version,
    action: run.action_type,
    target: run.target,
    target_type: run.target_type === 'network' ? 'CIDR prefix' : run.target_type,
    duration: run.duration_minutes == null ? null : `${run.duration_minutes} min`,
    response_allowed: run.policy_outcome === 'AUTO_ALLOWED' ? 'Yes — Automatically authorized'
      : run.approval_status === 'APPROVED' ? 'Yes — Approved'
      : run.policy_outcome === 'NOT_ALLOWED' ? 'No — Policy denied' : null,
    approval_status: run.approval_status,
    execution_status: executionStatus(run),
    execution_eligibility_note: run.dispatch_note,
    executor: run.executor === 'cortex' ? 'Cortex' : run.executor,
    cortex_job: run.result?.cortex_job_id,
    cortex_responder: run.result?.cortex_responder_id,
    cortex_job_status: run.result?.cortex_job_status,
    enforcement_binding: run.verification?.enforcement_id ?? run.result?.enforcement_id,
    enforcement_location: run.result?.enforcement_kind ? label(run.result.enforcement_kind) : null,
    monitored_asset: run.result?.monitored_asset,
    restoration_binding: run.rollback?.enforcement_id,
    execution_result: run.result?.message,
    execution_recorded_at: run.result?.at,
    independent_verification: run.verification
      ? `${run.verification.status} — ${run.verification.message}` : null,
    verified_at: run.verification?.at,
    scheduled_expiry: run.expiry_id ? run.expires_at : null,
    containment_expiry: run.expiry_status,
    expiry_completed_at: run.expiry_completed_at,
    expiry_error: run.expiry_error,
    rollback_action: run.rollback?.action_type,
    rollback_status: run.rollback?.status,
    rollback_cortex_job: run.rollback?.cortex_job_id,
    rollback_responder: run.rollback?.cortex_responder_id,
    rollback_recorded_at: run.rollback?.at,
    final_containment_state: state === 'restored' && run.action_type === 'block_ip'
      ? 'Restored — target independently observed absent from its managed firewall set'
      : state ? restorationLabels[state] : null,
  }
  return Object.fromEntries(Object.entries(result).filter(([, value]) => value != null))
}

function proposalDetails(proposal: ResponseProposal) {
  const approval = proposal.approval_status
  const outcome = proposal.policy_outcome
  const authorization = approval === 'REJECTED' ? 'Rejected'
    : approval === 'EXPIRED' ? 'Approval expired'
    : approval === 'CANCELLED' ? 'Approval cancelled'
    : approval === 'APPROVED' ? 'Approved'
    : outcome === 'AUTO_ALLOWED' ? 'Automatically authorized'
    : outcome === 'NOT_ALLOWED' ? 'Not authorized'
    : outcome === 'APPROVAL_REQUIRED' ? 'Awaiting approval'
    : 'Proposed'
  return {
    ...Object.fromEntries(Object.entries(proposal).filter(([, value]) => value != null)),
    authorization,
    execution: proposal.endpoint_status?.note ?? proposal.dispatch_note ?? 'No execution recorded',
  }
}

function EnrolledResponseDetails({ proposal }: { proposal: ResponseProposal }) {
  const [restoredStatus, setRestoredStatus] = useState<EnrolledEndpointStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const endpoint = restoredStatus ?? proposal.endpoint_status

  async function restore() {
    if (!endpoint?.can_restore || busy) return

    if (!window.confirm(`Request restoration for ${proposal.target}?`)) return

    setBusy(true)
    setError('')

    try {
      const result = await api<EnrolledEndpointStatus>(
        `/responses/enrolled/${encodeURIComponent(proposal.proposed_action_id)}/restore`,
        { method: 'POST', timeoutMs: 30000 },
      )
      setRestoredStatus(result)
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Restoration request failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <Detail
        title={endpoint ? 'Enrolled response' : 'Proposed response'}
        value={{
          ...proposalDetails(proposal),
          execution: endpoint?.note ?? 'No execution recorded',
          endpoint_status: endpoint?.status,
          verified_result: endpoint?.result,
        }}
      />
      {endpoint?.can_restore && (
        <button
          className="btn"
          type="button"
          disabled={busy}
          onClick={() => void restore()}
        >
          {busy ? 'Requesting restoration…' : 'Restore target'}
        </button>
      )}
      {restoredStatus && (
        <button className="btn small" type="button" onClick={() => window.location.reload()}>
          Refresh restoration status
        </button>
      )}
      {error && <p role="alert">{error}</p>}
    </div>
  )
}

export function TechnicalEvidence({ data }: { data: Investigation }) {
  const [open, setOpen] = useState(false)
  return (
    <details className="info-toggle" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>Technical evidence</summary>
      {open && (
        <div className="info-toggle-body">
          <pre style={{ overflow: 'auto', maxHeight: 480 }}>{JSON.stringify(data, null, 2)}</pre>
        </div>
      )}
    </details>
  )
}

type ReportVersion = { version: number; captured_at: string }

export function IncidentReport({ incidentId }: { incidentId: string }) {
  const [open, setOpen] = useState(false)
  const [report, setReport] = useState<Investigation | null>(null)
  const [versions, setVersions] = useState<ReportVersion[]>([])
  const [version, setVersion] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const path = `/incidents/${encodeURIComponent(incidentId)}/report`

  const hasCurrentReport = report !== null && version === null

  useEffect(() => {
    if (!open || !hasCurrentReport || loading) return

    let request: AbortController | null = null
    const timer = window.setInterval(async () => {
      if (request || document.visibilityState !== 'visible') return
      request = new AbortController()
      const { signal } = request
      try {
        const next = await api<Investigation>(path, { signal })
        if (!signal.aborted) {
          setReport(next)
          setError(null)
        }
      } catch (failure) {
        if (!signal.aborted) {
          setError(failure instanceof Error ? failure.message : 'Incident report refresh failed')
        }
      } finally {
        request = null
      }
    }, 10000)

    return () => {
      window.clearInterval(timer)
      request?.abort()
    }
  }, [open, hasCurrentReport, loading, path])

  async function load(selected: number | null = null, capture = false) {
    setLoading(true)
    setError(null)
    try {
      if (selected == null && !capture) {
        setReport(await api<Investigation>(path))
        setVersion(null)
      } else {
        const result = await api<ReportVersion & { report: Investigation }>(
          `${path}/versions${capture ? '' : `/${selected}`}`, { method: capture ? 'POST' : 'GET' },
        )
        setReport(result.report)
        setVersion(result.version)
      }
      setVersions(await api<ReportVersion[]>(`${path}/versions`))
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Incident report unavailable')
    } finally {
      setLoading(false)
    }
  }

  return (
    <details className="info-toggle" onToggle={(event) => {
      setOpen(event.currentTarget.open)
      if (event.currentTarget.open && !report && !loading) void load()
    }}>
      <summary>Incident report</summary>
      <div className="info-toggle-body">
      {loading && <p role="status">Loading incident report…</p>}
      {error && <p role="alert">{error}</p>}
      {report && (
        <>
          <div className="toolbar">
            <select className="select-input" aria-label="Incident report version"
              value={version ?? ''} disabled={loading}
              onChange={(event) => void load(event.target.value ? Number(event.target.value) : null)}>
              <option value="">Current report</option>
              {versions.map((item) => <option key={item.version} value={item.version}>
                Version {item.version} · {new Date(item.captured_at).toLocaleString()}
              </option>)}
            </select>
            <button className="btn" type="button" disabled={loading} onClick={() => void load(null, true)}>
              Save current report
            </button>
          </div>
          <Toggles nested>
            <Detail title="Detections" value={report.detections} />
            <Detail title="Investigation revisions" value={report.investigation_revisions} />
            <Detail title="Response lifecycle" value={report.responses} />
            <Detail title="Incident timeline" value={report.timeline} />
          </Toggles>
        </>
      )}
      </div>
    </details>
  )
}

type IncidentEvent = {
  alert_id: string
  observed_at: string
  event_text: string
  metadata: Record<string, unknown>
}
type IncidentEvidencePage = {
  total: number
  items: IncidentEvent[]
  next_cursor: string | null
  logical_network_observation_count?: number
  attempt_summary?: {
    confirmed_individual_events: number
    aggregate_records: number
    matched_aggregate_records?: number
    largest_reported_aggregate: number | null
    largest_rule_reported_frequency?: number | null
    certainty: string
  } | null
}

function IncidentEvidence({ incidentId }: { incidentId: string }) {
  const [page, setPage] = useState<IncidentEvidencePage | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function load(cursor?: string) {
    setLoading(true)
    setError(null)
    try {
      const query = cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''
      setPage(await api<IncidentEvidencePage>(`/incidents/${encodeURIComponent(incidentId)}/evidence?limit=25${query}`))
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Incident evidence unavailable.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <details className="info-toggle" onToggle={(event) => {
      if (event.currentTarget.open && !page && !error && !loading) void load()
    }}>
      <summary>Correlated Wazuh events{page ? ` (${page.total})` : ''}</summary>
      <div className="info-toggle-body">
      {loading && <p role="status">Loading incident evidence…</p>}
      {error && <p role="alert">{error}</p>}
      {!!page?.logical_network_observation_count && (
        <p className="workspace-text">{page.logical_network_observation_count} distinct packet observations.</p>
      )}
      {page?.attempt_summary && (
        <p className="workspace-text">
          {page.attempt_summary.confirmed_individual_events} individual SSH events confirmed.
          {page.attempt_summary.certainty !== 'confirmed' &&
            ` ${page.attempt_summary.aggregate_records} aggregate records may overlap these events.`}
          {page.attempt_summary.matched_aggregate_records
            ? ` ${page.attempt_summary.matched_aggregate_records} aggregate records matched to individual evidence.`
            : null}
          {page.attempt_summary.largest_rule_reported_frequency != null &&
            ` Wazuh rule-reported frequency: ${page.attempt_summary.largest_rule_reported_frequency}.`}
          {page.attempt_summary.largest_reported_aggregate != null &&
            ` Largest reported aggregate: ${page.attempt_summary.largest_reported_aggregate}.`}
        </p>
      )}
      {page?.items.map((event) => (
        <section key={event.alert_id} className="workspace-text">
          <h4>{event.alert_id}</h4>
          <time dateTime={event.observed_at}>{new Date(event.observed_at).toLocaleString()}</time>
          <p>{event.event_text}</p>
          {event.metadata.original_wazuh_event != null && (
            <TechnicalEvidence data={{ original_wazuh_event: event.metadata.original_wazuh_event }} />
          )}
        </section>
      ))}
      {page?.items.length === 0 && <p>No incident events recorded.</p>}
      <button className="btn" type="button" disabled={loading} onClick={() => void load()}>
        {error ? 'Retry evidence' : 'First page'}
      </button>
      {page?.next_cursor && (
        <button className="btn" type="button" disabled={loading}
          onClick={() => void load(page.next_cursor ?? undefined)}>Next page</button>
      )}
      </div>
    </details>
  )
}

function InvestigationDetails({
  alertId,
  section,
}: {
  alertId: string
  section: Section
}) {
  const [data, setData] = useState<Investigation | null>(null)
  const [responses, setResponses] = useState<InvestigationResponses | null>(null)
  const [responseError, setResponseError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    let running = false

    async function load() {
      if (running) return
      running = true
      try {
        const result = await api<Investigation>(
          `/investigations/${encodeURIComponent(alertId)}`
        )
        if (!cancelled) {
          setData(result)
          setError(null)
          setLoading(false)
        }
        if (section !== 'evidence') {
          try {
            const response = await api<InvestigationResponses>(
              `/investigations/${encodeURIComponent(alertId)}/responses`
            )
            if (!cancelled) {
              setResponses(response)
              setResponseError(null)
            }
          } catch (failure) {
            if (!cancelled) {
              setResponseError(failure instanceof Error ? failure.message : 'Response history unavailable')
            }
          }
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Investigation unavailable')
          setLoading(false)
        }
      } finally {
        running = false
      }
    }

    void load()

    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void load()
    }, 10000)

    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [alertId, section])

  if (loading) {
    return <p className="workspace-text">Loading live investigation...</p>
  }

  if (!data) {
    return (
      <p className="workspace-text">
        Investigation not available yet.
        {error ? ` ${error}` : ''}
      </p>
    )
  }

  if (section === 'evidence') {
    return (
      <div>
        {error && <p role="status">Investigation refresh failed. {error}</p>}
        <Toggles>
          <Detail title="Wazuh event" value={data.normalized_event} />
          <Detail title="Evidence records" value={data.evidence_records} />
          <Detail title="Evidence sufficiency" value={data.evidence_sufficiency} />
          <Detail
            title="MISP threat intelligence"
            value={data.misp_error != null ? 'Enrichment unavailable' : data.misp_enrichment}
          />
          <Detail title="Analysis verification" value={data.analysis_verification} />
          <Detail title="Investigation trace" value={data.investigation_trace} />
          {typeof data.incident_id === 'string' && <IncidentEvidence key={data.incident_id} incidentId={data.incident_id} />}
          <TechnicalEvidence data={data} />
        </Toggles>
      </div>
    )
  }

  const hasProposals = Array.isArray(data.proposed_actions) && data.proposed_actions.length > 0
  function recordedResponse(title: string) {
    const runs = responses?.items ?? []
    const proposals = (responses?.proposals ?? []).filter(
      (proposal) => !runs.some((run) => run.proposed_action_id === proposal.proposed_action_id),
    )
    return (
      <>
        {responseError && <p role="status">
          {responses ? 'Showing last loaded response history.' : 'Response history unavailable.'} {responseError}
        </p>}
        {runs.map((run) => (
          <Detail key={run.response_action_id} title={title} value={responseDetails(run)} />
        ))}
        {proposals.map((proposal) => (
          <EnrolledResponseDetails
            key={proposal.proposed_action_id}
            proposal={proposal}
          />
        ))}
        {responses && runs.length === 0 && proposals.length === 0 && (
          <Detail title={title} value={
            hasProposals ? 'No structured execution recorded' : data?.execution_result
          } />
        )}
      </>
    )
  }

  if (section === 'response') {
    return (
      <div>
        {error && <p role="status">Investigation refresh failed. {error}</p>}
        <Toggles>
          <Detail title="AI response recommendation" value={data.response_proposal} />
          <Detail title="Proposed actions" value={data.proposed_actions} />
          <Detail title="Action risk assessments" value={data.action_risk_assessments} />
          <Detail title="Deterministic action policy" value={data.action_policy_decisions} />
          <Detail title="Approval requests" value={data.approval_requests} />
          {responses?.items.length === 0 && !hasProposals && <Detail title="Legacy response plan" value={data.response_plan} />}
          {recordedResponse('Response lifecycle')}
        </Toggles>
      </div>
    )
  }

  // The Qwen analysis: its key fields in a table, everything else in closed sections
  const parsed = structuredValue(data.analysis)
  const analysis = parsed && typeof parsed === 'object' && !Array.isArray(parsed)
    ? parsed as Record<string, unknown>
    : null
  const analysisRest = analysis
    ? Object.entries(analysis).filter(([key]) => !ANALYSIS_HEADLINE.includes(key))
    : []

  return (
    <div>
      <h3 className="workspace-subhead">AI investigation</h3>
      {error && <p role="status">Investigation refresh failed. {error}</p>}
      {analysis && (
        <>
          <p className="analysis-caption">Qwen analysis</p>
          <AnalysisSummary analysis={analysis} />
        </>
      )}
      <Toggles>
        {analysis
          ? analysisRest.map(([key, value]) => <Detail key={key} title={label(key)} value={value} />)
          : <Detail title="Qwen analysis" value={data.analysis} />}
        <Detail title="ML classification" value={(data.alert_metadata as Investigation | undefined)?.event_ml_prediction ?? data.ml_prediction} />
        {(data.alert_metadata as Investigation | undefined)?.normalized_security_classification != null &&
          <Detail title="Normalized security classification" value={(data.alert_metadata as Investigation).normalized_security_classification} />}
        {data.ml_error != null && <Detail title="ML error" value={data.ml_error} />}
        <Detail title="Incident risk assessment" value={data.risk_assessment} />
        {(data.policy_decision as Investigation | undefined)?.policy_id === 'POL-STRUCTURED-ACTION-V2' ? (
          <Detail title="Structured policy summary" value={{
            policy: 'Structured Action Policy',
            matched: (data.policy_decision as Investigation).matched,
            reason: (data.policy_decision as Investigation).reason,
          }} />
        ) : <Detail title="Legacy incident policy decision" value={data.policy_decision} />}
        <Detail title="AI recommended response" value={data.response_proposal} />
        <Detail title="Deterministic action decisions" value={data.action_policy_decisions} />
        {recordedResponse('Actual execution result')}
        {typeof data.incident_id === 'string' && <IncidentReport key={data.incident_id} incidentId={data.incident_id} />}
      </Toggles>
      {data.investigation_budget_exhausted === true && (
        <p className="workspace-text">
          Investigation budget exhausted; check the trace and escalation status.
        </p>
      )}
    </div>
  )
}

export default function LiveInvestigationDetails(props: { alertId: string; section: Section }) {
  return <InvestigationDetails key={props.alertId} {...props} />
}