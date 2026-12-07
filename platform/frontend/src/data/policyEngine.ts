import type { PolicySnapshot } from '../types/approvalTypes'
import type { ApproverRole, Tier2ActionName } from '../types/policyTypes'
import type { ApprovalLimits, ListStanding, ProtectedTarget, ResponsePolicy } from '../types/responsePoliciesTypes'
import { ACTION_CATALOGUE, APPROVER_LABELS, formatMinutes, POLICY_CAPS, ROLE_RANK } from './agentPolicyData'

function ipToNumber(ip: string) {
  const parts = ip.split('.')

  if (parts.length !== 4) {
    return null
  }

  let value = 0

  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) {
      return null
    }

    value = value * 256 + Number(part)
  }

  return value
}

export function isValidIp(ip: string) {
  return ipToNumber(ip) !== null
}

export function listStanding(policy: ResponsePolicy, key: string): ListStanding {
  if (policy.blacklist.some((entry) => entry.enabled !== false && entry.action === key)) {
    return 'blacklisted'
  }

  return policy.whitelist.some((entry) => entry.enabled !== false && entry.action === key) ? 'whitelisted' : 'unlisted'
}

export const whitelistEntry = (policy: ResponsePolicy, key: string) =>
  policy.whitelist.find((entry) => entry.enabled !== false && entry.action === key)

export type StandingLabel = 'Automatic' | 'Needs approval' | 'Blacklisted' | 'Not listed'

export function standingLabel(policy: ResponsePolicy, key: string): StandingLabel {
  const standing = listStanding(policy, key)

  if (standing === 'blacklisted') {
    return 'Blacklisted'
  }

  return standing === 'whitelisted' ? whitelistEntry(policy, key)!.mode : 'Not listed'
}

export const policyLabel = (snapshot: Pick<PolicySnapshot, 'version' | 'action'>) =>
  `Response policy v${snapshot.version}: ${snapshot.action}`

export type LimitField = 'maxMinutes' | 'defaultMinutes' | 'approver' | 'windowMinutes' | 'minRisk'

export function limitProblems(name: Tier2ActionName, limits: ApprovalLimits): Partial<Record<LimitField, string>> {
  const cap = POLICY_CAPS[name]
  const problems: Partial<Record<LimitField, string>> = {}
  const whole = (value: number | undefined): value is number =>
    typeof value === 'number' && Number.isInteger(value) && value >= 1

  if (cap.maxMinutes === undefined) {
    if (limits.maxMinutes !== undefined || limits.defaultMinutes !== undefined) {
      problems.maxMinutes = `${name} has no duration, so it has no default or longest time.`
    }
  } else {
    if (!whole(limits.maxMinutes)) {
      problems.maxMinutes = 'Enter a whole number of minutes for the longest allowed, 1 or more.'
    } else if (limits.maxMinutes > cap.maxMinutes) {
      problems.maxMinutes = `${name} can run for ${formatMinutes(cap.maxMinutes)} at most (Agent Action Policy), so the longest allowed cannot be more than that.`
    }

    if (!whole(limits.defaultMinutes)) {
      problems.defaultMinutes = 'Enter a whole number of minutes for the default duration, 1 or more.'
    } else if (whole(limits.maxMinutes) && limits.defaultMinutes > limits.maxMinutes) {
      problems.defaultMinutes = 'The default duration cannot be longer than the longest allowed.'
    }
  }

  if (!roleSatisfies(limits.approver, cap.approver)) {
    problems.approver = `${name} needs a ${APPROVER_LABELS[cap.approver]} or higher to approve it (Agent Action Policy).`
  }

  if (!whole(limits.windowMinutes)) {
    problems.windowMinutes = 'Enter a whole number of minutes to decide, 1 or more.'
  } else if (limits.windowMinutes > cap.windowMinutes) {
    problems.windowMinutes = `A person has ${cap.windowMinutes} min to decide at most (Agent Action Policy), so the time to decide cannot be more than that.`
  }

  if (typeof limits.minRisk !== 'number' || !Number.isInteger(limits.minRisk) || limits.minRisk < 0 || limits.minRisk > 100) {
    problems.minRisk = 'Enter a minimum risk from 0 to 100.'
  } else if (limits.minRisk < cap.minRisk) {
    problems.minRisk = `${name} needs a minimum risk of ${cap.minRisk} or more (Agent Action Policy), so the minimum cannot be lower.`
  }

  return problems
}

export function limitRefusal(name: Tier2ActionName, limits: ApprovalLimits): string | null {
  const problems = limitProblems(name, limits)
  const first = (['maxMinutes', 'defaultMinutes', 'approver', 'windowMinutes', 'minRisk'] as const).find((field) => problems[field])

  return first ? problems[first]! : null
}

function isBlockTarget(value: string) {
  const [base, bits, ...extra] = value.split('/')
  if (extra.length || (bits !== undefined && !/^\d+$/.test(bits))) return false
  if (isValidIp(base)) return bits === undefined || Number(bits) <= 32
  if (!base.includes(':') || !/^[0-9a-f:.]+$/i.test(base) || Number(bits ?? 0) > 128) return false
  try {
    return Boolean(new URL(`http://[${base}]/`).hostname)
  } catch {
    return false
  }
}

export function protectedTargetRefusal(
  kind: 'block' | 'isolate',
  value: string,
  list: ProtectedTarget[],
): string | null {
  const text = value.trim()

  if (!text) {
    return kind === 'block' ? 'Enter an IP address or range.' : 'Enter a host name.'
  }

  if (kind === 'block' && !isBlockTarget(text)) {
    return `${text} is not an IP address or range (for example 198.51.100.7 or 198.51.100.0/24).`
  }

  if (list.some((target) => target.value.toLowerCase() === text.toLowerCase())) {
    return `${text} is already on the ${kind === 'block' ? 'Never block' : 'Never isolate'} list.`
  }

  return null
}

const rowsOfTier = (tier: 1 | 2 | 3) => ACTION_CATALOGUE.filter((row) => row.tier === tier)

export function policyRefusal(policy: ResponsePolicy, saved: ResponsePolicy): string | null {
  for (const entry of policy.whitelist) {
    const row = catalogueRowFor(entry.action)

    if (!row) {
      return `${entry.action} is not in the action catalogue.`
    }

    if (row.tier === 3) {
      return `${entry.action} is a prohibited action and can never be on the whitelist.`
    }

    if (policy.blacklist.some((other) => other.action === entry.action)) {
      return `${entry.action} is on both lists.`
    }

    if (row.tier === 2) {
      if (entry.mode === 'Automatic' && entry.action !== 'block_ip') {
        return `${entry.action} always needs a person to approve it, so it cannot run automatically (Agent Action Policy).`
      }

      if (!entry.limits) {
        return `${entry.action} needs its approval limits.`
      }

      if (entry.action === 'block_ip' && entry.mode === 'Automatic') {
        if (!policy.authorizedBlockTargets?.length) return 'Automatic block_ip requires explicit authorized enforcement scopes.'
        if (entry.limits.defaultMinutes === undefined || entry.limits.defaultMinutes > 5) return 'Automatic block_ip requires a default duration of 1 to 5 minutes.'
      }
      const problem = limitRefusal(entry.action as Tier2ActionName, entry.limits)

      if (problem) {
        return problem
      }
    }
  }

  for (const row of rowsOfTier(3)) {
    if (!policy.blacklist.some((entry) => entry.action === row.key && entry.required)) {
      return 'The six prohibited actions stay on the blacklist.'
    }
  }

  const lists = [
    ['Never block', policy.neverBlock, saved.neverBlock.filter((target) => target.required)],
    ['Never isolate', policy.neverIsolate, saved.neverIsolate.filter((target) => target.required)],
  ] as const

  for (const [title, list, seeds] of lists) {
    if (seeds.some((seed) => !list.some((target) => target.value === seed.value && target.required))) {
      return `The Agent Action Policy's entries stay on the ${title} list.`
    }
  }

  const bad = policy.neverBlock.find((target) => !isBlockTarget(target.value))

  if (bad) {
    return `${bad.value} is not an IP address or range.`
  }

  const emptyHost = policy.neverIsolate.find((target) => !target.value.trim())

  return emptyHost ? 'A host name is needed.' : null
}

const minutesWord = (minutes: number | undefined) => (minutes === undefined ? 'none' : formatMinutes(minutes))

export function listChanges(before: ResponsePolicy, after: ResponsePolicy): string[] {
  const changes: string[] = []
  const keys = [
    ...new Set([
      ...ACTION_CATALOGUE.map((row) => row.key),
      ...before.whitelist.map((entry) => entry.action),
      ...after.whitelist.map((entry) => entry.action),
      ...before.blacklist.map((entry) => entry.action),
      ...after.blacklist.map((entry) => entry.action),
    ]),
  ]

  for (const key of keys) {
    const was = standingLabel(before, key)
    const now = standingLabel(after, key)

    const oldEntry = [...before.whitelist, ...before.blacklist].find((entry) => entry.action === key)
    const newEntry = [...after.whitelist, ...after.blacklist].find((entry) => entry.action === key)
    if (was !== now) {
      changes.push(`${key}: ${was} → ${now}`)
    } else if (Boolean(oldEntry) !== Boolean(newEntry)) {
      changes.push(`${key}: ${newEntry ? 'added' : 'removed'}`)
    }

    const oldLimits = before.whitelist.find((entry) => entry.action === key)?.limits
    const newLimits = after.whitelist.find((entry) => entry.action === key)?.limits
    if (oldLimits && newLimits) {
      const rows: Array<[string, string, string]> = [
        ['default duration', minutesWord(oldLimits.defaultMinutes), minutesWord(newLimits.defaultMinutes)],
        ['longest allowed', minutesWord(oldLimits.maxMinutes), minutesWord(newLimits.maxMinutes)],
        ['approver', APPROVER_LABELS[oldLimits.approver], APPROVER_LABELS[newLimits.approver]],
        ['time to decide', formatMinutes(oldLimits.windowMinutes), formatMinutes(newLimits.windowMinutes)],
        ['minimum risk', String(oldLimits.minRisk), String(newLimits.minRisk)],
      ]

      for (const [label, old, next] of rows) {
        if (old !== next) {
          changes.push(`${key} ${label}: ${old} → ${next}`)
        }
      }
    }
  }

  const targets = [
    ['Never block', before.neverBlock, after.neverBlock],
    ['Never isolate', before.neverIsolate, after.neverIsolate],
  ] as const

  for (const [title, was, now] of targets) {
    for (const target of now.filter((item) => !was.some((old) => old.value === item.value))) {
      changes.push(`${title}: added ${target.value}`)
    }

    for (const target of now) {
      const old = was.find((item) => item.value === target.value)
      if (old && (old.enabled !== false) !== (target.enabled !== false)) {
        changes.push(`${title}: ${target.enabled === false ? 'disabled' : 'enabled'} ${target.value}`)
      }
    }

    for (const target of was.filter((item) => !now.some((next) => next.value === item.value))) {
      changes.push(`${title}: removed ${target.value}`)
    }
  }

  if (JSON.stringify(before.authorizedBlockTargets ?? null) !== JSON.stringify(after.authorizedBlockTargets ?? null)) {
    changes.push('Authorized IP enforcement scopes changed')
  }

  return changes
}

export function roleSatisfies(role: ApproverRole, required: ApproverRole) {
  return ROLE_RANK[role] >= ROLE_RANK[required]
}

export function clockOf(time: string) {
  return time.slice(11, 16)
}

export function catalogueRowFor(actionName: string) {
  return ACTION_CATALOGUE.find((row) => row.key === actionName)
}
