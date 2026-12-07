import { useEffect, useState } from 'react'
import { api } from '../api/client'

import {
  ACTION_CATALOGUE,
  APPROVER_LABELS,
  formatMinutes,
  tierWords,
  type Assumption,
  type CatalogueRow,
} from '../data/agentPolicyData'

import { standingLabel } from '../data/policyEngine'
import type { ApprovalLimits } from '../types/responsePoliciesTypes'
import { useAdminState } from '../hooks/useAdminState'
import { statusTone } from '../utils/statusTone'

import TableScroll from './TableScroll'

// "30 min default · 24 h longest · SOC analyst · minimum risk 70", or nothing when the action has no limits
function limitsText(limits: ApprovalLimits | undefined) {
  if (!limits) {
    return ''
  }

  return [
    limits.defaultMinutes !== undefined ? `${formatMinutes(limits.defaultMinutes)} default` : '',
    limits.maxMinutes !== undefined ? `${formatMinutes(limits.maxMinutes)} longest` : '',
    APPROVER_LABELS[limits.approver],
    `${limits.windowMinutes} min to decide`,
    `minimum risk ${limits.minRisk}`,
  ]
    .filter(Boolean)
    .join(' · ')
}

const TIER_TONE = { 1: 'ok', 2: 'warn', 3: 'danger' } as const

type ResponseCapabilities = {
  temporary_ip: {
    execution_disabled: boolean
    dispatch_adapter: boolean
    verification_adapter: boolean
    rollback_adapter: boolean
    restrictions?: string[]
  }
}

const CORTEX_RESTRICTIONS: Record<string, string> = {
  console_profile: 'The console release profile disables Cortex execution.',
  execution_flag_disabled: 'The backend execution gate is disabled.',
  operator_execution_disabled: 'An operator has disabled response execution.',
  shadow_mode: 'Shadow mode permits evaluation only.',
  adapter_configuration_invalid: 'The Cortex responder or TLS configuration is invalid.',
  incomplete_adapters: 'Cortex dispatch, independent verification, and rollback adapters are required.',
}

function blockCapability(capabilities: ResponseCapabilities | null) {
  const ip = capabilities?.temporary_ip
  if (!ip) return 'Cortex readiness is unavailable.'
  if (ip.restrictions?.length) {
    return ip.restrictions.map((restriction) =>
      CORTEX_RESTRICTIONS[restriction] ?? 'Cortex reported an execution restriction.',
    ).join(' ')
  }
  if (ip.execution_disabled) return 'Response execution is disabled.'
  if (!ip.dispatch_adapter || !ip.verification_adapter || !ip.rollback_adapter) {
    return CORTEX_RESTRICTIONS.incomplete_adapters
  }
  return 'Cortex adapters initialized. Policy authorization and independent verification are required.'
}

// A value the PDF does not give: tagged, with its note in plain sight
function Assumed({ note }: { note: Assumption }) {
  return (
    <span className="assumption" data-assumption={note.field}>
      <span className="assumption-tag">Assumption</span> {note.note}
    </span>
  )
}

const noteFor = (row: CatalogueRow, field: Assumption['field']) => row.assumed.find((item) => item.field === field)

// A dash for "not applicable", with the words for a screen reader
function NotApplicable() {
  return (
    <>
      <span aria-hidden="true">{'—'}</span> <span className="visually-hidden">Not applicable</span>
    </>
  )
}

/*
  The Agent Action Catalogue as one table: every action the agent has,
  its tier in words, what the policy PDF says about it, and where each
  value comes from. Built from ACTION_CATALOGUE, the same rows the
  policy editor reads.
*/
function ActionCatalogue() {
  // The policy's current standing for each action (listed, mode, limits)
  const { responsePolicy } = useAdminState()
  const [capabilities, setCapabilities] = useState<ResponseCapabilities | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    api<ResponseCapabilities>('/response-capabilities', { signal: controller.signal })
      .then((value) => { if (!controller.signal.aborted) setCapabilities(value) })
      .catch(() => undefined)
    return () => controller.abort()
  }, [])

  return (
    <div className="card catalogue" data-catalogue>
      <div className="catalogue-head">
        <h2>Action catalogue</h2>
        <p className="sub">
          The catalogue describes policy capabilities and limits. The Response policy column shows the active
          policy. Higher-impact actions require approval and a supported execution adapter.
        </p>
      </div>

      <TableScroll label="Action catalogue">
        <table>
          <caption className="visually-hidden">
            The 21 actions of the agent action catalogue, grouped by tier, with where each stands in the response policy
          </caption>
          <thead>
            <tr>
              <th scope="col">Action</th>
              <th scope="col">Tier</th>
              <th scope="col">When the agent uses it</th>
              <th scope="col">Catalogue default</th>
              <th scope="col">Catalogue maximum</th>
              <th scope="col">Catalogue approver and window</th>
              <th scope="col">Reversible</th>
              <th scope="col">Response policy</th>
              <th scope="col">Source</th>
            </tr>
          </thead>
          <tbody>
            {ACTION_CATALOGUE.map((row) => {
              const does = noteFor(row, 'does')
              const reversible = noteFor(row, 'reversible')
              let executionSupport
              if (row.key === 'block_ip') {
                executionSupport = blockCapability(capabilities)
              } else if (row.key === 'kill_process' || row.key === 'quarantine_file') {
                executionSupport = 'Available only through the gated endpoint lab integration'
              } else if (row.tier === 2) {
                const requirements: Record<string, string> = {
                  isolate_host: 'The isolated Agent 001 controller supports isolate and restore. General endpoint isolation requires a verified adapter.',
                  suspend_user_session: 'Disposable-account process suspension is fixture-scoped. A production session requires an authenticated session-to-host and account binding.',
                  lock_account: 'Disposable account locking has a local adapter. Production account locking requires an enrolled identity provider and verification.',
                  reset_password: 'Disposable password rotation has a scoped adapter. Production password rotation and account recovery require an enrolled identity provider.',
                }
                executionSupport = requirements[row.key] ?? 'Execution adapter unavailable' 
              }

              return (
                <tr key={row.key} data-catalogue-row={row.key} data-tier={row.tier}>
                  <td data-field="action">
                    <span className={row.tier === 3 ? 'catalogue-action' : 'mono catalogue-action'}>{row.action}</span>
                    {row.does && <span className="catalogue-does">{row.does}</span>}
                    {executionSupport && <span className="catalogue-does">{executionSupport}</span>}
                    {does && <Assumed note={does} />}
                  </td>
                  <td data-field="tier">
                    <span className={`pill ${TIER_TONE[row.tier]}`}>Tier {row.tier}</span>{' '}
                    <span className="catalogue-tier-words">{tierWords(row)}</span>
                  </td>
                  <td data-field="when">
                    {row.whenUsed}
                    {row.why && <span className="catalogue-does">Why: {row.why}</span>}
                    {row.tier === 2 && row.riskFloor !== undefined && row.confidenceFloor !== undefined && (
                      <span className="catalogue-does" data-field="floor">
                        Floor: risk {row.riskFloor} and confidence {row.confidenceFloor.toFixed(2)}
                      </span>
                    )}
                  </td>
                  <td data-field="default">
                    {row.defaultMinutes !== undefined ? formatMinutes(row.defaultMinutes) : <NotApplicable />}
                  </td>
                  <td data-field="maximum">
                    {row.maxMinutes !== undefined ? formatMinutes(row.maxMinutes) : <NotApplicable />}
                  </td>
                  <td data-field="approver">
                    {row.approver && row.approvalWindowMinutes !== undefined ? (
                      <>
                        {APPROVER_LABELS[row.approver]}{' '}
                        <span className="catalogue-does">{row.approvalWindowMinutes} min window</span>
                      </>
                    ) : (
                      <NotApplicable />
                    )}
                  </td>
                  <td data-field="reversible">
                    {row.key === 'kill_process' || row.key === 'reset_password' ? 'No' : row.reversible}
                    {reversible && <Assumed note={reversible} />}
                  </td>
                  <td data-field="policy">
                    <span className={`pill ${statusTone(standingLabel(responsePolicy, row.key))}`}>
                      {standingLabel(responsePolicy, row.key)}
                    </span>
                    {limitsText(responsePolicy.whitelist.find((entry) => entry.action === row.key)?.limits) && (
                      <span className="catalogue-does" data-field="policyLimits">
                        {limitsText(responsePolicy.whitelist.find((entry) => entry.action === row.key)?.limits)}
                      </span>
                    )}
                  </td>
                  <td data-field="source">
                    <span className="mono">{row.source}</span>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </TableScroll>
    </div>
  )
}

export default ActionCatalogue
