import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'

import { fromResponsePolicy, toResponsePolicy, toUserRecord } from '../api/adapters'
import type { ApiActionPolicyDocument, ApiUser } from '../api/apiTypes'
import { ApiError, api } from '../api/client'
import { fromConfiguration, toConfiguration, type ApiConfiguration } from '../api/settingsApi'
import { useLiveData } from '../api/liveDataContext'
import { listChanges, policyRefusal } from '../data/policyEngine'
import { AdminContext } from '../hooks/adminContext'
import { useResponsePolicy } from '../hooks/useResponsePolicy'
import type { AdminSessionUser, AdminState, LiveUserActions, UserFields } from '../types/adminStateTypes'
import type { ConfigurationValues } from '../types/configurationTypes'
import type { ServiceRecord } from '../types/systemHealthTypes'

const emptyConfiguration: ConfigurationValues = {
  organization: '', workspace: '', correlationWindowMinutes: '', criticalRiskThreshold: '',
  minimumAlertDisplayRisk: '',
  loggingDestination: '', loggingMode: '', hotStorageDays: '', auditRetentionDays: '',
  criticalAlertNotification: '',
}
const emptyServices: ServiceRecord[] = []

function AdminStateProvider({ user, children }: { user: AdminSessionUser; children: ReactNode }) {
  const live = useLiveData()
  const refreshLive = live.refresh
  const { policy: responsePolicy, policyRef, setPolicy } = useResponsePolicy()
  const [configuration, setConfiguration] = useState(emptyConfiguration)
  const [configurationLoaded, setConfigurationLoaded] = useState(false)
  const [configurationError, setConfigurationError] = useState<string | null>(null)
  const [configurationAttempt, setConfigurationAttempt] = useState(0)
  const [serviceOverride, setServiceOverride] = useState<{
    previous: ServiceRecord[] | null
    results: ServiceRecord[]
  } | null>(null)
  const configurationVersion = useRef(0)
  const users = live.users.items ?? []
  const services = serviceOverride && serviceOverride.previous === live.services.items
    ? serviceOverride.results : live.services.items ?? emptyServices
  const currentUserId = users.find((record) => record.email === user.email)?.id ?? ''

  useEffect(() => {
    let cancelled = false
    api<ApiConfiguration>('/configuration')
      .then((doc) => {
        if (cancelled) return
        configurationVersion.current = doc.version
        setConfiguration(toConfiguration(doc))
        setConfigurationLoaded(true)
        setConfigurationError(null)
      })
      .catch((error: unknown) => {
        if (!cancelled) setConfigurationError(error instanceof Error ? error.message : 'Configuration unavailable.')
      })
    return () => { cancelled = true }
  }, [configurationAttempt])

  const liveUsers = useMemo<LiveUserActions>(() => {
    const NOT_SET = 'Not set'
    const body = (fields: UserFields) => ({
      name: fields.name.trim(),
      email: fields.email.trim(),
      role: fields.role,
      department: fields.department.trim() === NOT_SET ? '' : fields.department.trim(),
      phone: fields.phone.trim() === NOT_SET ? '' : fields.phone.trim(),
    })
    const message = (error: unknown) => (error instanceof Error ? error.message : 'The backend refused the change.')
    const path = (userId: string) => `/users/${encodeURIComponent(userId)}`
    type Issued = { user: ApiUser; temporary_password: string; totp_uri: string | null }

    async function attempt(run: () => Promise<unknown>) {
      try {
        await run()
        return null
      } catch (error) {
        return message(error)
      } finally {
        refreshLive()
      }
    }

    return {
      async create(fields, active) {
        try {
          const issued = await api<Issued>('/users', { method: 'POST', body: body(fields) })

          if (!active) {
            await api(`${path(issued.user.user_id)}/status`, { method: 'POST', body: { active: false } })
          }

          return {
            credentials: {
              user: toUserRecord(issued.user),
              temporaryPassword: issued.temporary_password,
              totpUri: issued.totp_uri,
              newAccount: true,
            },
          }
        } catch (error) {
          return { error: message(error) }
        } finally {
          refreshLive()
        }
      },
      update: (userId, fields, active) =>
        attempt(async () => {
          await api(path(userId), { method: 'PUT', body: body(fields) })

          if (active !== null) {
            await api(`${path(userId)}/status`, { method: 'POST', body: { active } })
          }
        }),
      setActive: (userId, active) =>
        attempt(() => api(`${path(userId)}/status`, { method: 'POST', body: { active } })),
      remove: (userId) => attempt(() => api(path(userId), { method: 'DELETE' })),
      async resetMfa(userId) {
        try {
          const issued = await api<{ user: ApiUser; totp_uri: string }>(`${path(userId)}/reset-mfa`, { method: 'POST' })

          return {
            credentials: { user: toUserRecord(issued.user), temporaryPassword: null, totpUri: issued.totp_uri },
          }
        } catch (error) {
          return { error: message(error) }
        } finally {
          refreshLive()
        }
      },
      async resetPassword(userId) {
        try {
          const issued = await api<Issued>(`${path(userId)}/reset-password`, { method: 'POST' })

          return {
            credentials: {
              user: toUserRecord(issued.user),
              temporaryPassword: issued.temporary_password,
              totpUri: null,
            },
          }
        } catch (error) {
          return { error: message(error) }
        }
      },
    }
  }, [refreshLive])

  const value: AdminState = {
    responsePolicy,
    users,
    services,
    configuration,
    configurationLoaded,
    configurationError,
    retryConfiguration() {
      setConfigurationError(null)
      setConfigurationAttempt((attempt) => attempt + 1)
    },
    auditLogs: live.audit.items ?? [],
    auditIntegrity: live.auditIntegrity,
    auditLinks: {},
    currentUserId,
    liveUsers,
    updateServices(update) {
      const results = update(services)
      setServiceOverride({ previous: live.services.items, results })
      return results
    },
    async saveResponsePolicy(next, reason) {
      const before = policyRef.current
      const refusal = policyRefusal(next)
      if (refusal) return refusal
      if (listChanges(before, next).length === 0) return null
      try {
        const saved = await api<ApiActionPolicyDocument>('/policies/actions', {
          method: 'PUT',
          body: { ...fromResponsePolicy(next), base_version: before.version, reason },
        })
        setPolicy(toResponsePolicy(saved))
        refreshLive()
        return null
      } catch (error) {
        if (error instanceof ApiError && error.status === 409) {
          return 'The policy has changed. Reload the page before saving a new version.'
        }
        return error instanceof Error ? error.message : 'The policy could not be saved.'
      }
    },
    async saveConfiguration(values) {
      if (!configurationLoaded) return 'Configuration has not loaded.'
      try {
        const doc = await api<ApiConfiguration>('/configuration', {
          method: 'PUT',
          body: fromConfiguration(values, configurationVersion.current),
        })
        configurationVersion.current = doc.version
        setConfiguration(toConfiguration(doc))
        refreshLive()
        return null
      } catch (error) {
        return error instanceof Error ? error.message : 'The configuration could not be saved.'
      }
    },
  }
  return <AdminContext.Provider value={value}>{children}</AdminContext.Provider>
}

export default AdminStateProvider
