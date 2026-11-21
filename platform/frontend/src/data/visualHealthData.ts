import type { PlainIconName } from '../components/PlainIcon'
import type { CheckKey, ConsoleKey } from '../types/servicePanelTypes'
import type { ServiceStatus } from '../types/systemHealthTypes'

export type HealthTone = 'ok' | 'warn' | 'bad'

// How each service word reads to a non-technical person
export const PLAIN_HEALTH: Record<ServiceStatus, { word: string; tone: HealthTone; icon: PlainIconName; says: string }> = {
  Running: { word: 'Healthy', tone: 'ok', icon: 'check', says: 'Working as it should.' },
  Degraded: { word: 'Running slow', tone: 'warn', icon: 'gauge', says: 'It is working, but slower than it should be.' },
  Starting: { word: 'Starting up', tone: 'warn', icon: 'hourglass', says: 'It is still starting up. Give it a minute.' },
  Unverified: { word: 'Not checked yet', tone: 'warn', icon: 'question', says: 'I could not check this one yet.' },
  Failed: { word: 'Down', tone: 'bad', icon: 'alarm', says: 'It has stopped working and needs someone to look at it.' },
  Stopped: { word: 'Stopped', tone: 'bad', icon: 'stop', says: 'It is switched off right now.' },
}

// Which console a VM service belongs to (Docker has none)
export const CONSOLE_OF_CHECK: Partial<Record<CheckKey, ConsoleKey>> = {
  manager: 'wazuh',
  indexer: 'wazuh',
  dashboard: 'wazuh',
  misp: 'misp',
  cortex: 'cortex',
}

export const TAB_ICONS: Record<string, PlainIconName> = {
  overview: 'temple',
  wazuh: 'shield',
  cortex: 'flask',
  misp: 'web',
  health: 'pulse',
}

export const TONE_WORDS: Record<'ok' | 'caution' | 'danger' | 'neutral', string> = {
  ok: 'All good',
  caution: 'Needs a look',
  danger: 'Needs help',
  neutral: '',
}
