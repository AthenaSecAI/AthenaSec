import type { AuditLinks } from '../data/auditChain'

import type { AuditIntegrity, AuditLogRecord } from './auditLogsTypes'
import type { ConfigurationValues } from './configurationTypes'
import type { ResponsePolicy } from './responsePoliciesTypes'
import type { ServiceRecord } from './systemHealthTypes'
import type { UserRecord } from './userManagementTypes'

// Who is signed in, for audit events and self-protection
export type AdminSessionUser = {
  name: string
  email: string
  role: 'Analyst' | 'Administrator'
}

// Shared administration state from the backend.
export type AdminState = {
  responsePolicy: ResponsePolicy
  users: UserRecord[]
  services: ServiceRecord[]
  configuration: ConfigurationValues
  configurationLoaded: boolean
  configurationError: string | null
  retryConfiguration: () => void
  // Audit records, newest first
  auditLogs: AuditLogRecord[]
  // Whether the audit hash chain verifies for exactly these records; null while it is being computed
  auditIntegrity: AuditIntegrity | null
  // The hashes recorded for each record when it was added, by record id
  auditLinks: AuditLinks
  // The signed-in user's record id, or '' when they have none (analysts)
  currentUserId: string

  // Resolves to the reason it was refused (a value past a PDF cap, or the backend's answer), or null when
  // it was saved or nothing changed. The backend saves the version and its audit event.
  saveResponsePolicy: (next: ResponsePolicy, reason: string) => Promise<string | null>

  liveUsers: LiveUserActions

  // Applies a check or refresh to the current services and returns them; `label` names what ran
  updateServices: (
    update: (services: ServiceRecord[]) => ServiceRecord[],
    label: 'check' | 'check-all' | 'refresh',
  ) => ServiceRecord[]

  // Resolves to why it was not saved, or null. Live mode saves it on the backend (audited there).
  saveConfiguration: (values: ConfigurationValues) => Promise<string | null>
}

// What an administrator fills in for an account
export type UserFields = {
  name: string
  email: string
  role: UserRecord['role']
  department: string
  phone: string
}

// Shown once after creating an account or resetting its password
export type IssuedCredentials = {
  user: UserRecord
  // null for a two-factor reset (the password stays)
  temporaryPassword: string | null
  // otpauth:// link for the authenticator app (a two-factor reset only; new accounts
  // scan their own QR code on first sign-in)
  totpUri: string | null
  // A brand-new account (not a reset)
  newAccount?: boolean
}

// Each resolves to an error message, or null (or the credentials) when the backend saved it
export type LiveUserActions = {
  create: (fields: UserFields, active: boolean) => Promise<{ error: string } | { credentials: IssuedCredentials }>
  // active null leaves the status alone (always the case for your own account)
  update: (userId: string, fields: UserFields, active: boolean | null) => Promise<string | null>
  setActive: (userId: string, active: boolean) => Promise<string | null>
  remove: (userId: string) => Promise<string | null>
  resetPassword: (userId: string) => Promise<{ error: string } | { credentials: IssuedCredentials }>
  resetMfa: (userId: string) => Promise<{ error: string } | { credentials: IssuedCredentials }>
}
