import type { AuditCategory, AuditLogRecord, AuditResult } from '../types/auditLogsTypes'

// Visual mode's History page: plain sentences, friendly names, time-of-day groups

export const HISTORY_KIND: Record<AuditCategory, { label: string; icon: 'key' | 'sliders' | 'people' | 'shield' | 'gear' }> = {
  Authentication: { label: 'Signing in', icon: 'key' },
  'Response Policy': { label: 'Rules', icon: 'sliders' },
  'User Management': { label: 'People', icon: 'people' },
  'Incident Response': { label: 'Responses', icon: 'shield' },
  System: { label: 'System', icon: 'gear' },
}

export const HISTORY_RESULT: Record<AuditResult, { label: string; tone: 'ok' | 'warn' | 'danger' }> = {
  Success: { label: 'Done', tone: 'ok' },
  Failed: { label: 'Did not work', tone: 'warn' },
  Denied: { label: 'Blocked', tone: 'danger' },
}

const lowerFirst = (text: string) => text.charAt(0).toLowerCase() + text.slice(1)

const PAST_VERB =
  /^(Updated|Executed|Saved|Created|Requested|Rejected|Refreshed|Checked|Completed|Advanced|Armed|Simulated|Took|Used|Approved|Changed|Deleted|Reset|Suspended|Activated)\b/

/* One sentence for the entry, e.g. "System Administrator updated response policy" */
export function historySentence(log: AuditLogRecord): string {
  switch (log.eventType) {
    case 'policy_violation_blocked':
      return 'Athena stopped an action that broke the rules'
    case 'approval_timed_out':
      return 'An approval ran out of time'
    case 'action_expired':
      return 'An action expired before anyone approved it'
    case 'action_failed':
      return 'An automatic action did not finish'
  }

  if (/^Login denied/i.test(log.action)) return `${log.user} was not allowed to sign in`
  if (/^Failed MFA/i.test(log.action)) return `${log.user} gave a wrong two-step code`

  const action = log.action.replace(/_/g, ' ')
  return PAST_VERB.test(action) ? `${log.user} ${lowerFirst(action)}` : `${log.user}: ${lowerFirst(action)}`
}

const PARTS = ['Overnight', 'morning', 'afternoon', 'evening'] as const

function partOfDay(timestamp: string) {
  const hour = Number(timestamp.slice(11, 13))
  return hour < 6 ? 0 : hour < 12 ? 1 : hour < 18 ? 2 : 3
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

// "2026-08-03" → "3 Aug"
const dayWords = (timestamp: string) => `${Number(timestamp.slice(8, 10))} ${MONTHS[Number(timestamp.slice(5, 7)) - 1] ?? ''}`

export type HistoryGroup = { key: string; label: string; logs: AuditLogRecord[] }

/*
  Groups keep the order of the list they are given (newest first). The
  newest day reads "This afternoon"; other days read "2 Aug, afternoon".
*/
export function groupHistory(logs: AuditLogRecord[]): HistoryGroup[] {
  const newestDay = logs.reduce((day, log) => (log.timestamp.slice(0, 10) > day ? log.timestamp.slice(0, 10) : day), '')
  const groups: HistoryGroup[] = []

  logs.forEach((log) => {
    const day = log.timestamp.slice(0, 10)
    const part = partOfDay(log.timestamp)
    const key = `${day}-${part}`
    let group = groups.find((item) => item.key === key)

    if (!group) {
      const name = PARTS[part]
      const label =
        day === newestDay
          ? part === 0
            ? 'Overnight'
            : `This ${name}`
          : `${dayWords(log.timestamp)}, ${name.toLowerCase()}`
      group = { key, label, logs: [] }
      groups.push(group)
    }

    group.logs.push(log)
  })

  return groups
}
