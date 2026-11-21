import type { AlertRecord } from '../types/alertsTypes'

/*
  Visual mode's words: the same facts as Technical mode, said for someone
  who does not read IP addresses or MITRE ids. Nothing here adds a fact;
  it only rephrases the alert record.
*/

export type AttackGroup = AlertRecord['attackGroup']
export type Severity = AlertRecord['severity']

export const PLAIN_ATTACK: Record<AttackGroup, { short: string; headline: string; meaning: string }> = {
  'Brute Force': {
    short: 'Password guessing',
    headline: 'Someone is trying to guess a password',
    meaning: 'An outside address keeps trying passwords until one works.',
  },
  'Privilege Escalation': {
    short: 'Power grab',
    headline: 'A program tried to give itself admin powers',
    meaning: 'Something on a device tried to take more control than it should have.',
  },
  'Command and Control': {
    short: 'Calling an attacker',
    headline: 'A device may be taking orders from an attacker',
    meaning: 'A device keeps calling out to an address that attackers use to send instructions.',
  },
  Other: {
    short: 'Something unusual',
    headline: 'Unusual activity was spotted',
    meaning: 'Something did not match normal behaviour and is worth a look.',
  },
}

// Worst first, so the scale reads left to right from calm to urgent
export const SEVERITY_SCALE: Severity[] = ['Low', 'Medium', 'High', 'Critical']

export const PLAIN_SEVERITY: Record<Severity, string> = {
  Low: 'Minor',
  Medium: 'Keep an eye on it',
  High: 'Serious',
  Critical: 'Act now',
}

// "endpoint-01" reads "device endpoint-01"; anything else stays as named
export const plainPlace = (endpoint: string) =>
  /^endpoint-/i.test(endpoint) ? `device ${endpoint}` : endpoint
