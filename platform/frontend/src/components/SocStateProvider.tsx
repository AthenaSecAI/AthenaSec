import type { ApprovalRecord } from '../types/approvalTypes'
import { useMemo, useState, type ReactNode } from 'react'

import { api } from '../api/client'
import { useLiveData } from '../api/liveDataContext'
import { caseActionStates } from '../data/statusSummary'
import { SocContext } from '../hooks/socContext'
import type { AlertRecord, AlertStatus } from '../types/alertsTypes'
import type { CaseRecord, CaseStatus } from '../types/casesTypes'
import type { ExecutionRecord } from '../types/incidentResponseTypes'
import type { AnalystAction, CaseEvent, SocState } from '../types/socTypes'

const NO_APPROVAL_CONTEXT: ApprovalRecord[] = []
const NO_ALERTS: AlertRecord[] = []
const NO_CASES: CaseRecord[] = []
const NO_RUNS: ExecutionRecord[] = []

type SocStateProviderProps = {
  currentUser: string
  children: ReactNode
}

/*
  Analyst actions. Only the changes are stored; the seed data stays
  untouched and the current view is derived from both.

  Live mode: each change shows at once, is sent to the backend, and the lists are
  fetched again. The local changes are dropped whenever a new copy of the alerts or
  cases arrives, so the backend's state wins. A refused change is put back and the
  reason shown (LiveNotice).
*/
function SocStateProvider({ currentUser, children }: SocStateProviderProps) {
  const [statusChanges, setStatusChanges] = useState<Record<string, AlertStatus>>({})
  const [assignments, setAssignments] = useState<Record<string, string>>({})
  // What ran, the approvals behind it and their tokens come from the approval flow (above the routes)

  const [actions, setActions] = useState<AnalystAction[]>([])
  const [caseStatusChanges, setCaseStatusChanges] = useState<Record<string, CaseStatus>>({})
  const [caseAssignments, setCaseAssignments] = useState<Record<string, string>>({})
  // Case id -> action index -> ticked (manual actions only)
  const [caseTicks, setCaseTicks] = useState<Record<string, Record<number, boolean>>>({})
  const [caseEvents] = useState<CaseEvent[]>([])

  const live = useLiveData()
  const seedAlerts = live.alerts.items ?? NO_ALERTS
  const seedCases = live.cases.items ?? NO_CASES
  const { refresh: refreshLive, setNotice } = live
  const executions = live.responses.items ?? NO_RUNS

  // A new copy from the backend replaces this tab's pending changes
  const [seenAlerts, setSeenAlerts] = useState(seedAlerts)
  const [seenCases, setSeenCases] = useState(seedCases)

  if (seenAlerts !== seedAlerts) {
    setSeenAlerts(seedAlerts)
    setStatusChanges({})
    setAssignments({})
  }

  if (seenCases !== seedCases) {
    setSeenCases(seedCases)
    setCaseStatusChanges({})
    setCaseAssignments({})
    setCaseTicks({})
  }

  const alerts = useMemo(
    () =>
      seedAlerts.map((alert) => ({
        ...alert,
        status: statusChanges[alert.id] ?? alert.status,
        assignedAnalyst: assignments[alert.id] ?? alert.assignedAnalyst,
      })),
    [seedAlerts, statusChanges, assignments],
  )

  const cases = useMemo(
    () =>
      seedCases.map((caseItem) => {
        const status = caseStatusChanges[caseItem.id]
        const assignedAnalyst = caseAssignments[caseItem.id]
        return status || assignedAnalyst
          ? {
              ...caseItem,
              status: status ?? caseItem.status,
              assignedAnalyst: assignedAnalyst ?? caseItem.assignedAnalyst,
              lastUpdated: 'Just now',
            }
          : caseItem
      }),
    [seedCases, caseStatusChanges, caseAssignments],
  )

  const caseActions = useMemo(
    () =>
      Object.fromEntries(
        cases.map((caseItem) => [
          caseItem.id,
          caseActionStates(caseItem, executions, caseTicks[caseItem.id]),
        ]),
      ),
    [cases, executions, caseTicks],
  )

  const value = useMemo<SocState>(() => {
    function record(alertId: string, label: string) {
      setActions((current) => [...current, { alertId, label }])
    }

    // Live mode: send the change; on failure run undo and say why
    function send(path: string, body: unknown, undo: () => void, method: 'POST' | 'PUT' = 'POST') {
      api(path, { method, body })
        .then(() => refreshLive())
        .catch((error: unknown) => {
          undo()
          setNotice(`Not saved: ${error instanceof Error ? error.message : 'the backend refused the change.'}`)
        })
    }

    return {
      alerts,
      executions,
      cases,
      caseActions,
      actions,
      caseEvents,
      currentUser,
      approvals: NO_APPROVAL_CONTEXT,

      // Closed <-> Open, as on the Alerts page before
      toggleAlertStatus(alertId, fallback) {
        const alert = alerts.find((item) => item.id === alertId) ?? fallback

        if (!alert) {
          return
        }

        const next: AlertStatus = alert.status === 'Closed' ? 'Open' : 'Closed'
        setStatusChanges((current) => ({ ...current, [alertId]: next }))
        record(alertId, `${next === 'Closed' ? 'Closed' : 'Reopened'} by ${currentUser}`)
        send(`/alerts/${encodeURIComponent(alertId)}/status`, { status: next.toLowerCase() }, () =>
          setStatusChanges((current) => ({ ...current, [alertId]: alert.status })),
        )
      },

      assignToMe(alertId, fallback) {
        const alert = alerts.find((item) => item.id === alertId) ?? fallback

        if (!alert || alert.assignedAnalyst === currentUser) {
          return
        }

        setAssignments((current) => ({ ...current, [alertId]: currentUser }))
        record(alertId, `Assigned to ${currentUser}`)
        send(`/alerts/${encodeURIComponent(alertId)}/assign`, undefined, () =>
          setAssignments((current) => ({ ...current, [alertId]: alert.assignedAnalyst })),
        )
      },

      // Open <-> Closed, as on the Cases page before ("Last updated" becomes "Just now")
      toggleCaseStatus(caseId) {
        const caseItem = cases.find((item) => item.id === caseId)

        if (!caseItem) {
          return
        }

        const next: CaseStatus = caseItem.status === 'Closed' ? 'Open' : 'Closed'
        setCaseStatusChanges((current) => ({ ...current, [caseId]: next }))

        send(`/cases/${encodeURIComponent(caseId)}/status`, { status: next.toLowerCase() }, () =>
          setCaseStatusChanges((current) => ({ ...current, [caseId]: caseItem.status })),
        )
      },

      assignCaseToMe(caseId) {
        const caseItem = cases.find((item) => item.id === caseId)

        if (!caseItem || caseItem.assignedAnalyst === currentUser) {
          return
        }

        setCaseAssignments((current) => ({ ...current, [caseId]: currentUser }))
        send(`/cases/${encodeURIComponent(caseId)}/assign`, undefined, () =>
          setCaseAssignments((current) => ({ ...current, [caseId]: caseItem.assignedAnalyst })),
        )
      },

      toggleCaseAction(caseId, index) {
        const action = caseActions[caseId]?.[index]

        // Actions a response run carries out can't be ticked by hand
        if (!action || action.runId || action.approvalId) {
          return
        }

        setCaseTicks((current) => ({
          ...current,
          [caseId]: { ...current[caseId], [index]: !action.done },
        }))

        const position = cases.find((item) => item.id === caseId)?.recommendedActions[index]?.position ?? index
        send(
          `/cases/${encodeURIComponent(caseId)}/actions/${position}`,
          { done: !action.done },
          () => setCaseTicks((current) => ({ ...current, [caseId]: { ...current[caseId], [index]: action.done } })),
          'PUT',
        )
      },
    }
  }, [alerts, executions, cases, caseActions, actions, caseEvents, currentUser, refreshLive, setNotice])

  return <SocContext.Provider value={value}>{children}</SocContext.Provider>
}

export default SocStateProvider