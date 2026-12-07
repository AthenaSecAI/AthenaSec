import { createContext, useContext } from 'react'
import type { ApiApproval, ApiIncidentMetrics, ApiHostMetrics, ApiWazuhWorkload } from './apiTypes'

import type { AlertRecord } from '../types/alertsTypes'
import type { AuditIntegrity, AuditLogRecord } from '../types/auditLogsTypes'
import type { CaseRecord } from '../types/casesTypes'
import type { ExecutionRecord } from '../types/incidentResponseTypes'
import type { ServiceRecord } from '../types/systemHealthTypes'
import type { UserRecord } from '../types/userManagementTypes'

// One list loaded from the backend. null = no snapshot loaded
export type LiveList<T> = { items: T[] | null; error: string | null; lastSuccess?: number }

export type LiveData = {
  loading: boolean
  alerts: LiveList<AlertRecord>
  cases: LiveList<CaseRecord>
  users: LiveList<UserRecord>
  services: LiveList<ServiceRecord>
  hostMetrics: ApiHostMetrics | null
  wazuhWorkload: ApiWazuhWorkload | null
  audit: LiveList<AuditLogRecord>
  // Executed containment actions (GET /responses)
  responses: LiveList<ExecutionRecord>
  approvals: LiveList<ApiApproval>
  auditIntegrity: AuditIntegrity | null
  incidentMetrics: ApiIncidentMetrics | null
  // Fetch everything again (after an approval decision, for example)
  refresh: () => void
  // A change the backend refused or could not save, shown above every page until dismissed
  notice: string | null
  setNotice: (message: string | null) => void
}

const empty = { items: null, error: null }

export const LiveDataContext = createContext<LiveData>({
  loading: false,
  alerts: empty,
  cases: empty,
  users: empty,
  services: empty,
  hostMetrics: null,
  wazuhWorkload: null,
  audit: empty,
  responses: empty,
  approvals: empty,
  auditIntegrity: null,
  incidentMetrics: null,
  refresh: () => {},
  notice: null,
  setNotice: () => {},
})

export function useLiveData() {
  return useContext(LiveDataContext)
}
