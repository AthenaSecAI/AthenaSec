import type { UserRecord, UserRole } from '../types/userManagementTypes'

// Visual mode's People page: plain words and one combined "show" filter

export type PeopleShow = 'all' | 'attention' | 'Active' | 'Suspended' | UserRole

export const PEOPLE_SHOW_OPTIONS: { value: PeopleShow; label: string }[] = [
  { value: 'all', label: 'Everyone' },
  { value: 'attention', label: 'Needs attention' },
  { value: 'Active', label: 'Active' },
  { value: 'Suspended', label: 'Suspended' },
  { value: 'Administrator', label: 'Administrators' },
  { value: 'Analyst', label: 'Analysts' },
]

export const ROLE_WORDS: Record<UserRole, { title: string; meaning: string }> = {
  Administrator: { title: 'Administrator', meaning: 'Looks after settings and people' },
  Analyst: { title: 'Security analyst', meaning: 'Looks into threats' },
}

// A person needs attention when two-step sign-in is missing
export const needsAttention = (user: UserRecord) => !user.mfaEnabled

export function matchesShow(user: UserRecord, show: PeopleShow) {
  if (show === 'all') return true
  if (show === 'attention') return needsAttention(user)
  if (show === 'Active' || show === 'Suspended') return user.status === show
  return user.role === show
}

export function initials(name: string) {
  const letters = name
    .split(/\s+/)
    .filter(Boolean)
    .map((word) => word[0])
  return (letters.length > 1 ? letters[0] + letters[letters.length - 1] : (letters[0] ?? '?')).toUpperCase()
}

// A steady colour per person, so avatars look different but never jump around
export const avatarTone = (name: string) =>
  Array.from(name).reduce((sum, char) => sum + char.charCodeAt(0), 0) % 5
