import type { ApiApproval } from '../api/apiTypes'
import type { Role } from '../types/appTypes'
import type { AuditLogRecord } from '../types/auditLogsTypes'
import type { NotificationItem } from '../types/notificationTypes'

export function notificationsFor(role: Role, approvals: ApiApproval[], audit: AuditLogRecord[]): NotificationItem[] {
  const waiting: NotificationItem[] = approvals.filter((item) => item.status === 'PENDING').map((item) => ({
    id: item.approval_id,
    title: 'Approval pending',
    detail: `Request ${item.approval_id} for incident ${item.incident_id}`,
    page: 'approvals',
    highlight: item.approval_id,
    roles: [role],
  }))
  if (role !== 'Administrator') return waiting
  const violations: NotificationItem[] = audit
    .filter((log) => log.eventType === 'policy_violation_blocked')
    .map((log) => ({
      id: log.id,
      title: 'Policy violation blocked',
      detail: log.description,
      page: 'audit-logs',
      highlight: log.id,
      roles: [role],
    }))
  return [...violations, ...waiting]
}
