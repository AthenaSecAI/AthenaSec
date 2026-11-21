import type { AlertRecord } from '../types/alertsTypes'
import type { ApprovalRecord } from '../types/approvalTypes'

import { PLAIN_ATTACK, plainPlace } from './plainLanguageData'

/*
  Visual mode's words for Approvals: what Athena wants to do, in a sentence,
  and how a request ended. Only rephrases the approval and alert records;
  no IDs, addresses or hashes.
*/

const lowerFirst = (text: string) => text.charAt(0).toLowerCase() + text.slice(1)

const minutesWord = (minutes: number) => `${minutes} ${minutes === 1 ? 'minute' : 'minutes'}`

// "Athena wants to cut device endpoint-01 off the network for 30 minutes"
export function plainAsk(approval: ApprovalRecord, minutes = Number(approval.recommendation.action.params.duration_min)) {
  const { name, params } = approval.recommendation.action
  const length = Number.isFinite(minutes) ? ` for ${minutesWord(minutes)}` : ''

  if (name === 'isolate_host') {
    return `Athena wants to cut ${plainPlace(String(params.host))} off the network${length}`
  }

  if (name === 'block_ip') {
    return `Athena wants to block an outside address from reaching your systems${length}`
  }

  return `Athena wants to sign someone out and pause their account${length}`
}

// "because someone is trying to guess a password"; empty when the alert is not known
export const plainBecause = (alert: AlertRecord | undefined) =>
  alert ? `because ${lowerFirst(PLAIN_ATTACK[alert.attackGroup].headline)}` : ''

// How a request stands, as a short phrase
const PLAIN_STATE: Record<string, string> = {
  Waiting: 'Waiting for a decision',
  Approved: 'Approved, about to start',
  Executing: 'Happening now',
  Done: 'Done',
  Failed: 'It did not work',
  'Not run': 'Approved but did not run',
  Reversed: 'Done, then undone when time was up',
  Rejected: 'Turned down',
  'Timed out': 'Nobody decided in time',
}

export const plainState = (word: string) => PLAIN_STATE[word] ?? word
