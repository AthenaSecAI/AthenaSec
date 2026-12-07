import type { Role } from '../types/appTypes'

// Removed on sign-in and sign-out to clear obsolete browser storage.
export const AUTH_STORAGE_KEY = 'athenasec-remembered-user'

// How each role is named to people
export const ROLE_LABELS: Record<Role, string> = {
  Analyst: 'Security analyst',
  Administrator: 'Administrator',
}
export const PAGE_STORAGE_KEY = 'athenasec-current-page'

export const analystPages = [
  'dashboard',
  'alerts',
  'cases',
  'incident',
  'approvals',
  'profile',
]

export const adminPages = [
  'dashboard',
  'configuration',
  'response-policies',
  'approvals',
  'user-management',
  'audit-logs',
  'service-panel',
  'settings',
  'profile',
]
