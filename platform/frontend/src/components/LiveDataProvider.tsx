import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useLocation } from 'react-router-dom'

import { toAlertRecord, toAuditRecord, toCaseRecord, toExecutionRecord, toServiceRecord, toUserRecord } from '../api/adapters'
import type { ApiAlert, ApiApproval, ApiAuditEvent, ApiCase, ApiChainVerification, ApiIncidentMetrics, ApiResponseRun, ApiSystemHealth, ApiUser } from '../api/apiTypes'
import { api, apiList } from '../api/client'
import { LiveDataContext, type LiveData, type LiveList } from '../api/liveDataContext'
import type { Role } from '../types/appTypes'

type LiveDataProviderProps = {
  role: Role | null
  children: ReactNode
}

const IDLE = { items: null, error: null }
// New alerts show up on their own, without reloading the page or losing your place
const REFRESH_MS = 30000
const CHANGE_REFRESH_MS = 300

function keepLastSuccess<T>(previous: LiveList<T>, next: LiveList<T>): LiveList<T> {
  return next.error ? { ...previous, error: next.error } : next
}

// A failed request leaves the last successful snapshot available.
async function load<T>(request: () => Promise<T[]>): Promise<LiveList<T>> {
  try {
    return { items: await request(), error: null, lastSuccess: Date.now() }
  } catch (error) {
    return { items: null, error: error instanceof Error ? error.message : 'Could not load.' }
  }
}

function LiveDataProvider({ role, children }: LiveDataProviderProps) {
  const [notice, setNotice] = useState<string | null>(null)
  const [state, setState] = useState<Omit<LiveData, 'refresh' | 'notice' | 'setNotice'>>({
    loading: false,
    alerts: IDLE,
    cases: IDLE,
    users: IDLE,
    services: IDLE, hostMetrics: null, wazuhWorkload: null,
    audit: IDLE,
    responses: IDLE,
    approvals: IDLE,
    auditIntegrity: null,
    incidentMetrics: null,
  })
  const requestRefresh = useRef<(() => void) | null>(null)
  const refresh = useCallback(() => requestRefresh.current?.(), [])

  const active = role !== null
  const { pathname } = useLocation()
  const auditPage = pathname.endsWith('/audit-logs')
  const dashboard = pathname.endsWith('/dashboard') || pathname === '/app'
  const healthPage = pathname.endsWith('/service-panel') || pathname.endsWith('/system-health')

  useEffect(() => {
    if (!active) {
      return
    }

    let cancelled = false
    let running = false
    let queued = false
    let debounce: number | undefined
    const isAdmin = role === 'Administrator'
    const controller = new AbortController()
    const { signal } = controller
    let auditSnapshot: ApiAuditEvent[] | null = null
    let lastAuditCheck = 0
    let lastAuditRefresh = 0
    let lastServiceRefresh = 0
    let lastDashboardRefresh = 0
    let lastWorkflowRefresh = 0

    async function refreshAudit() {
      const before = auditSnapshot
      const latest = before?.[0]?.occurred_at
      if (latest) {
        const since = encodeURIComponent(latest)
        const delta = await apiList<ApiAuditEvent>('/audit?since=' + since, 1000, signal)
        const refreshed = new Set(delta.map((event) => event.event_id))
        auditSnapshot = [...delta, ...before.filter((event) => !refreshed.has(event.event_id))].slice(0, 1000)
      } else {
        auditSnapshot = await apiList<ApiAuditEvent>('/audit', 1000, signal)
      }
      return auditSnapshot.map(toAuditRecord)
    }

    async function run(force = false) {
      // One refresh at a time; a slow backend must not pile requests up
      if (running || cancelled) return

      running = true
      setState((current) => ({ ...current, loading: true }))

      const now = Date.now()
      const getAudit = isAdmin && (auditPage || dashboard) && (force || now - lastAuditRefresh >= 60_000)
      const getIntegrity = isAdmin && auditPage && (force || now - lastAuditCheck >= 120_000)
      const getHealth = force || now - lastServiceRefresh >= (healthPage ? 30_000 : 120_000)
      const getDashboard = dashboard && (force || now - lastDashboardRefresh >= 60_000)
      if (getAudit) lastAuditRefresh = now
      if (getIntegrity) lastAuditCheck = now
      if (getHealth) lastServiceRefresh = now
      const getWorkflow = force || now - lastWorkflowRefresh >= 60_000
      if (getDashboard) lastDashboardRefresh = now
      if (getWorkflow) lastWorkflowRefresh = now

      let health: ApiSystemHealth | undefined
      const [alerts, cases, services, responses, users, audit, integrity, approvals, incidentMetrics] = await Promise.all([
        load(() => apiList<ApiAlert>('/alerts?group_by_incident=true', 1000, signal).then((items) => items.map(toAlertRecord))),
        getWorkflow ? load(() => apiList<ApiCase>('/cases?include_history=false', 1000, signal).then((items) => items.map(toCaseRecord))) : null,
        getHealth ? load(() => api<ApiSystemHealth>('/system/health', { signal }).then((result) => {
          health = result
          return result.services.map(toServiceRecord)
        })) : null,
        getWorkflow ? load(() => apiList<ApiResponseRun>('/responses', 1000, signal).then((items) => items.map(toExecutionRecord))) : null,
        isAdmin && getHealth ? load(() => apiList<ApiUser>('/users', 1000, signal).then((items) => items.map(toUserRecord))) : null,
        getAudit ? load(refreshAudit) : null,
        getIntegrity ? api<ApiChainVerification>('/audit/verify', { signal }).catch(() => null) : undefined,
        load(() => apiList<ApiApproval>('/approvals', 1000, signal)),
        getDashboard ? api<ApiIncidentMetrics>('/dashboard/summary?group_by_incident=true', { signal }).catch(() => null) : null,
      ])

      running = false

      if (cancelled) {
        return
      }

      setState((previous) => ({
        loading: false,
        alerts: keepLastSuccess(previous.alerts, alerts),
        cases: cases ? keepLastSuccess(previous.cases, cases) : previous.cases,
        services: services ? keepLastSuccess(previous.services, services) : previous.services,
        hostMetrics: health?.metrics ?? previous.hostMetrics,
        wazuhWorkload: health?.wazuh_workload ?? previous.wazuhWorkload,
        responses: responses ? keepLastSuccess(previous.responses, responses) : previous.responses,
        users: users ? keepLastSuccess(previous.users, users) : previous.users,
        audit: audit ? keepLastSuccess(previous.audit, audit) : previous.audit,
        approvals: keepLastSuccess(previous.approvals, approvals),
        incidentMetrics: incidentMetrics?.alerts && incidentMetrics?.cases ? incidentMetrics : previous.incidentMetrics,
        auditIntegrity: integrity
          ? {
              status: integrity.valid ? 'intact' : 'broken',
              count: integrity.checked,
              brokenId: integrity.first_broken_seq !== null ? String(integrity.first_broken_seq) : undefined,
            }
          : integrity === undefined ? previous.auditIntegrity : null,
      }))

      if (queued) {
        queued = false
        scheduleRefresh()
      }
    }

    function scheduleRefresh() {
      if (running) {
        queued = true
      } else if (debounce === undefined) {
        debounce = window.setTimeout(() => {
          debounce = undefined
          if (running) queued = true
          else void run(true)
        }, CHANGE_REFRESH_MS)
      }
    }

    requestRefresh.current = scheduleRefresh

    // Refresh on a timer while the tab is in view, and at once when you come back to it
    function refreshIfVisible() {
      if (document.visibilityState === 'visible') {
        void run()
      }
    }

    void run()
    const timer = window.setInterval(refreshIfVisible, REFRESH_MS)
    document.addEventListener('visibilitychange', refreshIfVisible)

    return () => {
      cancelled = true
      controller.abort()
      requestRefresh.current = null
      window.clearTimeout(debounce)
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refreshIfVisible)
    }
  }, [active, role, auditPage, dashboard, healthPage])

  const value = useMemo<LiveData>(
    () => (active
      ? { ...state, refresh, notice, setNotice }
      : { ...state, refresh, notice: null, setNotice, alerts: IDLE, cases: IDLE, users: IDLE, services: IDLE, hostMetrics: null, wazuhWorkload: null, audit: IDLE, responses: IDLE, approvals: IDLE, auditIntegrity: null, incidentMetrics: null }),
    [active, state, refresh, notice],
  )

  return <LiveDataContext.Provider value={value}>{children}</LiveDataContext.Provider>
}

export default LiveDataProvider
