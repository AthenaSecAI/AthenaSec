import { useCallback, useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'

import type { ApiResponseRun } from '../api/apiTypes'
import { api } from '../api/client'
import { useDialog } from '../hooks/useDialog'

type LegacyResponse = {
  action_id: string
  incident_id: string
  investigation_id: string
  action_type: string
  target: string
  duration_minutes: number | null
  status: string
  note: string
  deadline: number | null
  updated_at: string
  can_restore: boolean
}

type Entry = Partial<ApiResponseRun> & {
  kind: 'native' | 'enrolled'
  response_id: string
  investigation_id?: string | null
  case_ids: string[]
  endpoint?: string | null
  created_at: string
  updated_at?: string
  note?: string
  can_restore: boolean
  can_verify?: boolean
  enrolled_execution_job_id?: string | null
  enrolled_evidence_sha256?: string | null
  external_verification_job_id?: string | null
  endpoint_observed_at?: string | null
  endpoint_observed_state?: 'present' | 'absent' | 'unknown' | null
  restoration_method?: 'external' | 'scheduled' | 'manual' | 'automatic' | null
}

type Result = { response_id: string; kind: Entry['kind']; status: string; message: string }
const captions: Record<string, string> = {
  block_ip: 'Unblock IP', isolate_host: 'Reconnect endpoint', lock_account: 'Unlock account',
  suspend_user_session: 'Resume session', quarantine_file: 'Restore file',
}
const keyOf = (entry: Entry) => `${entry.kind}:${entry.response_id}`
const words = (value?: string | null) => value ? value.replaceAll('_', ' ').replace(/^./, (char) => char.toUpperCase()) : 'Unavailable'
const time = (value?: string | null) => value && Number.isFinite(Date.parse(value))
  ? new Date(value).toLocaleString(undefined, { timeZoneName: 'short' }) : 'Unavailable'
const restoreLabel = (entry: Entry) => captions[entry.action_type ?? ''] ?? 'Restore'
const isEvidence = (entry: Entry) => ['get_asset_context', 'get_logs', 'capture_telemetry'].includes(entry.action_type ?? '')

function lifecycle(entry: Entry) {
  if (entry.restoration_method === 'external') return 'Externally restored'
  if (entry.restoration_status === 'restored' || entry.status === 'restored') {
    if (entry.restoration_method === 'manual') return 'Administrator restored'
    return ['automatic', 'scheduled'].includes(entry.restoration_method ?? '') ? 'Expired and verified restored' : 'Verified restored'
  }
  if (entry.expiry_status === 'FAILED' || entry.restoration_status === 'failed') return 'Restoration failed'
  if (entry.expiry_status === 'CLAIMED' || ['restoring', 'restore_observing', 'watchdog_observing'].includes(entry.status ?? '')
      || ['in_progress', 'pending'].includes(entry.restoration_status ?? '')) return 'Restoration pending'
  if (entry.status === 'failed') return 'Execution failed'
  if (entry.status === 'blocked') return 'Execution blocked'
  if (entry.endpoint_observed_state === 'unknown' || entry.status === 'unknown') return 'Unknown endpoint state'
  if (entry.restoration_status === 'unverified'
      || ['unknown', 'rollback_absence_observed'].includes(entry.recovery_outcome ?? '')) return 'Unverified'
  if (['sent', 'started', 'observing', 'credential_recovery'].includes(entry.status ?? '')) return 'Execution or verification pending'
  if (entry.restoration_status === 'active' || (entry.status === 'verified' && captions[entry.action_type ?? ''])) return 'Verified active'
  return words(entry.status)
}

function remaining(entry: Entry, now: number) {
  if (!entry.expires_at || !['Verified active', 'Restoration pending'].includes(lifecycle(entry))) return null
  const seconds = Math.ceil((Date.parse(entry.expires_at) - now) / 1000)
  if (!Number.isFinite(seconds)) return null
  return seconds > 0 ? `${Math.floor(seconds / 60)}m ${seconds % 60}s` : 'Window ended'
}

function RestoreDialog({ entries, cancel, submit }: {
  entries: Entry[]; cancel: () => void; submit: (reason: string) => void
}) {
  const dialog = useDialog(cancel)
  const [reason, setReason] = useState('')
  const label = entries.length === 1 ? restoreLabel(entries[0]) : 'Restore selected'
  return createPortal(
    <div className="modal-backdrop" role="presentation">
      <form ref={dialog} className="modal" role="dialog" aria-modal="true" aria-labelledby="endpointRestoreTitle"
        onSubmit={(event) => { event.preventDefault(); if (reason.trim()) submit(reason.trim()) }}>
        <h2 id="endpointRestoreTitle">{label}</h2>
        <div className="modal-body">
          <ul className="evidence-list">{entries.map((entry) =>
            <li key={keyOf(entry)}>{restoreLabel(entry)} · {entry.target} · {entry.response_id}</li>)}</ul>
          <label className="form-label" htmlFor="endpointRestoreReason">Reason for restoration</label>
          <textarea id="endpointRestoreReason" className="field-input" maxLength={500} required
            value={reason} onChange={(event) => setReason(event.target.value)} />
        </div>
        <div className="modal-actions">
          <button className="btn" type="button" onClick={cancel}>Cancel</button>
          <button className="btn primary" type="submit" disabled={!reason.trim()}>{label}</button>
        </div>
      </form>
    </div>, document.body,
  )
}

export default function EnrolledResponses({ administrator = false }: { administrator?: boolean }) {
  const [items, setItems] = useState<Entry[] | null>(null)
  const [available, setAvailable] = useState(true)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('')
  const [action, setAction] = useState('')
  const [order, setOrder] = useState('recent')
  const [now, setNow] = useState(() => Date.now())
  const [checked, setChecked] = useState<string[]>([])
  const [selection, setSelection] = useState<Entry[]>([])
  const [results, setResults] = useState<Result[]>([])
  const fetching = useRef(false)
  const working = useRef(false)

  const refresh = useCallback(async (signal?: AbortSignal) => {
    if (fetching.current) return
    fetching.current = true
    try {
      if (administrator) {
        const data = await api<{ items: Entry[] }>('/responses/enrolled?include_native=true', { signal })
        if (!signal?.aborted) setItems(data.items)
      } else {
        const data = await api<{ available: boolean; items: LegacyResponse[] }>('/responses/enrolled', { signal })
        if (!signal?.aborted) {
          setAvailable(data.available)
          setItems(data.items.map((item) => ({
            ...item, kind: 'enrolled', response_id: item.action_id, case_ids: [],
            created_at: item.updated_at, expires_at: typeof item.deadline === "number" && item.deadline > 0 && item.deadline < 4102444800
              ? new Date(item.deadline * 1000).toISOString() : null,
            can_restore: item.can_restore,
          })))
        }
      }
      if (!signal?.aborted) setError('')
    } catch (failure) {
      if (!signal?.aborted) setError(failure instanceof Error ? failure.message : 'Unable to retrieve responses.')
    } finally {
      fetching.current = false
    }
  }, [administrator])

  useEffect(() => {
    const controller = new AbortController()
    const initial = window.setTimeout(() => void refresh(controller.signal), 0)
    const tick = window.setInterval(() => setNow(Date.now()), 1000)
    const poll = window.setInterval(() => {
      if (!document.hidden && !working.current) void refresh(controller.signal)
    }, 30000)
    return () => {
      controller.abort()
      window.clearTimeout(initial)
      window.clearInterval(tick)
      window.clearInterval(poll)
    }
  }, [refresh])

  const all = items ?? []
  const query = search.trim().toLowerCase()
  const filtered = all.filter((entry) =>
    (!filter || lifecycle(entry) === filter) && (!action || entry.action_type === action) &&
    [entry.target, entry.action_type, entry.response_id, entry.proposed_action_id, entry.endpoint,
      entry.investigation_id, entry.incident_id, ...entry.case_ids].some((value) => value?.toLowerCase().includes(query)),
  ).sort((first, second) => (order === 'oldest' ? 1 : -1) * first.created_at.localeCompare(second.created_at))
  const evidence = filtered.filter(isEvidence)
  const visible = filtered.filter((entry) => !isEvidence(entry))
  const eligible = all.filter((entry) => entry.can_restore && checked.includes(keyOf(entry)))

  async function observe(entry?: Entry) {
    if (working.current) return
    if (!entry) { await refresh(); return }
    working.current = true
    setBusy(true)
    setError('')
    try {
      await api(`/responses/manage/${encodeURIComponent(entry.response_id)}/verify`, { method: 'POST', timeoutMs: 150000 })
      await refresh()
    } catch (failure) {
      await refresh()
      setError(failure instanceof Error ? failure.message : 'Endpoint check could not be confirmed.')
    } finally {
      working.current = false
      setBusy(false)
    }
  }

  function refreshVisible() {
    // Poll only records. Explicit refresh may check one visible native
    // obligation. The server enforces a persisted per-obligation cooldown.
    const oldest = [...visible].filter((entry) => entry.can_verify).sort((first, second) =>
      (first.endpoint_observed_at ?? '').localeCompare(second.endpoint_observed_at ?? ''))[0]
    void observe(administrator ? oldest : undefined)
  }

  async function restore(reason: string) {
    if (working.current) return
    working.current = true
    setBusy(true)
    setResults([])
    setSelection([])
    try {
      // Keep one existing restoration lifecycle in flight at a time.
      for (const entry of selection) {
        try {
          const data = await api<{ items: Result[] }>('/responses/manage/bulk-restore', {
            method: 'POST', timeoutMs: 300000,
            body: { reason, targets: [{ kind: entry.kind, response_id: entry.response_id }] },
          })
          setResults((current) => [...current, ...data.items])
        } catch (failure) {
          setResults((current) => [...current, {
            kind: entry.kind, response_id: entry.response_id, status: 'unconfirmed',
            message: failure instanceof Error ? failure.message : 'Request could not be confirmed.',
          }])
          // A transport failure may have left work in progress. Do not resubmit it.
        }
        setChecked((current) => current.filter((key) => key !== keyOf(entry)))
      }
      await refresh()
    } finally {
      working.current = false
      setBusy(false)
    }
  }

  return (
    <section className="card">
      <div className="headline">
        <h2>{administrator ? 'Endpoint Responses' : 'Enrolled Endpoint Responses'}</h2>
        <button className="btn" type="button" disabled={busy} onClick={refreshVisible}>Refresh</button>
      </div>
      {items && available && (
        <div style={{display:'grid', gridTemplateColumns:'repeat(auto-fit,minmax(140px,1fr))', gap:12, marginBottom:20}}>
          {[
            ['Response actions', all.filter((item) => !isEvidence(item)).length, '#c5aaff'],
            ['Restored', all.filter((item) => lifecycle(item).toLowerCase().endsWith('restored')).length, '#72d7ab'],
            ['Evidence records', all.filter(isEvidence).length, '#c5aaff'],
          ].map(([label, count, color]) => (
            <div className="card" key={label}><p className="sub">{label}</p>
              <strong style={{fontSize:32, color:String(color)}}>{count}</strong></div>
          ))}
        </div>
      )}
      <div className="toolbar">
        <input className="field-input" type="search" placeholder="Search endpoint responses..." aria-label="Search endpoint responses"
          value={search} onChange={(event) => setSearch(event.target.value)} />
        <select className="select-input" aria-label="Filter by response state" value={filter} onChange={(event) => setFilter(event.target.value)}>
          <option value="">All states</option>
          {[...new Set(all.map(lifecycle))].sort().map((state) => <option key={state}>{state}</option>)}
        </select>
        <select className="select-input" aria-label="Filter by response action" value={action} onChange={(event) => setAction(event.target.value)}>
          <option value="">All actions</option>
          {[...new Set(all.flatMap((entry) => entry.action_type ? [entry.action_type] : []))].sort()
            .map((name) => <option key={name} value={name}>{words(name)}</option>)}
        </select>
        <select className="select-input" aria-label="Sort endpoint responses" value={order} onChange={(event) => setOrder(event.target.value)}>
          <option value="recent">Most recent</option><option value="oldest">Oldest</option>
        </select>
        <span className="pill blue" role="status">{filtered.length} visible</span>
        {administrator && <button className="btn primary" type="button" disabled={busy || !eligible.length}
          onClick={() => setSelection(eligible)}>Restore selected ({eligible.length})</button>}
      </div>
      {error && <p role="alert">{error}</p>}
      {!items && !error && <p role="status">Loading live responses…</p>}
      {!available && <p>Enrolled response monitoring is unavailable.</p>}
      {items && available && !filtered.length && <p>No matching endpoint responses recorded.</p>}
      {results.length > 0 && <section className="card" aria-label="Restoration results"><h3>Restoration results</h3>
        <ul className="evidence-list">{results.map((result) => <li key={`${result.kind}:${result.response_id}`}>
          {result.response_id} · {words(result.status)} · {result.message}</li>)}</ul>
      </section>}
      {visible.map((entry) => {
        const state = lifecycle(entry)
        const restored = state.toLowerCase().endsWith('restored')
        const left = remaining(entry, now)
        return <div className="card" key={keyOf(entry)} style={{ marginTop: 12, padding: 16 }}>
          <div style={{display:'flex', justifyContent:'space-between', alignItems:'center', gap:12, marginBottom:12}}>
            <h3 style={{textTransform:'capitalize', fontSize:20}}>{words(entry.action_type)}</h3>
            <span className="pill" style={{color: restored ? '#72d7ab' : '#c5aaff', background: restored ? '#18352e' : '#35294b',
              padding:'6px 12px', borderRadius:6}}>{state}</span>
          </div>
          <p>Target: {entry.target} · Endpoint: {entry.endpoint ?? entry.result?.monitored_asset ?? 'Unavailable'}</p>
          {entry.note && <p>{entry.note}</p>}
          {entry.result?.message && <p>{entry.result.message}</p>}
          <p>Duration: {entry.duration_minutes == null ? 'Not recorded' : `${entry.duration_minutes} minutes`}</p>
          {entry.expires_at && <p>
            {entry.kind === 'enrolled' ? 'Estimated restoration deadline' : 'Restoration deadline'}: {time(entry.expires_at)}
            {left && ` · ${left}`}
          </p>}
          <p className="sub">Updated: {time(entry.updated_at ?? entry.created_at)}</p>
          <details style={{marginTop:14}}><summary style={{cursor:'pointer',color:'#c5aaff'}}>Technical details</summary>
            <dl className="facts run-facts">
              {[
                ['Response ID', entry.response_id], ['Action ID', entry.proposed_action_id ?? entry.response_id],
                ['Incident ID', entry.incident_id ?? 'Unavailable'], ['Investigation ID', entry.investigation_id ?? 'Unavailable'],
                ['Case IDs', entry.case_ids.join(', ') || 'None linked'], ['Recorded status', words(entry.status)],
                ['Authorization', entry.policy_outcome === 'AUTO_ALLOWED' ? 'Automatic policy' :
                  entry.policy_outcome === 'APPROVAL_REQUIRED' ? 'Human approval' : 'Unavailable'],
                ['Approval ID', entry.approval_id ?? 'None linked'],
                ['Independent verification', entry.verification ? words(entry.verification.status) :
                  entry.kind === 'enrolled' && ['verified', 'restored'].includes(entry.status ?? '') ? 'Verified' : 'Unavailable'],
                ['Verification time', time(entry.verification?.at ??
                  (entry.kind === 'enrolled' && ['verified', 'restored'].includes(entry.status ?? '') ? entry.updated_at : null))],
                ['Latest endpoint check', words(entry.endpoint_observed_state)],
                ['Endpoint check time', time(entry.endpoint_observed_at)],
                ['Execution job', entry.enrolled_execution_job_id ?? entry.result?.cortex_job_id ?? 'Unavailable'],
                ['Verification job', entry.external_verification_job_id ?? entry.verification?.cortex_job_id ?? 'Unavailable'],
                ['Restoration recorded', time(entry.expiry_completed_at ?? entry.rollback?.at ??
                  (entry.status === 'restored' ? entry.updated_at : null))],
              ].map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
            </dl>
            {entry.enrolled_evidence_sha256 && <p className="sub">Evidence SHA-256 {entry.enrolled_evidence_sha256}</p>}
            {entry.expiry_error && <p className="sub">{entry.expiry_error}</p>}
            {entry.rollback?.message && <p className="sub">{entry.rollback.message}</p>}
          </details>
          {!administrator && entry.can_restore && <button className="btn primary" type="button"
            disabled={busy} onClick={() => setSelection([entry])}>{restoreLabel(entry)}</button>}
          {administrator && <div className="toolbar">
            {entry.can_restore && <>
              <label><input type="checkbox" checked={checked.includes(keyOf(entry))}
                disabled={busy || (checked.length >= 10 && !checked.includes(keyOf(entry)))}
                onChange={(event) => setChecked((current) => event.target.checked
                  ? [...current, keyOf(entry)] : current.filter((key) => key !== keyOf(entry)))} /> Select {entry.response_id}</label>
              <button className="btn primary" type="button" disabled={busy} onClick={() => setSelection([entry])}>{restoreLabel(entry)}</button>
            </>}
            {entry.can_verify && <button className="btn" type="button" disabled={busy} onClick={() => void observe(entry)}>Check firewall state</button>}
          </div>}
        </div>
      })}
      <details className="card" style={{ marginTop:16 }}>
        <summary style={{cursor:'pointer', padding:12}}>Evidence collection history ({evidence.length})</summary>
        {evidence.map((entry) => <div key={keyOf(entry)} style={{padding:12,borderTop:'1px solid #353545'}}>
          <strong>{words(entry.action_type)}</strong><p className="sub">{entry.target} · {words(entry.status)}</p>
          {entry.note && <p>{entry.note}</p>}
          <details><summary>Technical details</summary><p className="mono">{entry.response_id}</p>
            <p className="mono">{entry.investigation_id}</p>
            {entry.enrolled_evidence_sha256 && <p className="sub">Evidence SHA-256 {entry.enrolled_evidence_sha256}</p>}</details>
          <p className="sub">{time(entry.updated_at ?? entry.created_at)}</p>
        </div>)}
      </details>
      {selection.length > 0 && <RestoreDialog entries={selection} cancel={() => setSelection([])} submit={(reason) => void restore(reason)} />}
    </section>
  )
}
