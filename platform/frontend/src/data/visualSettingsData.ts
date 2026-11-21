import type { SettingsBooleanKey, ThemePreference } from '../types/settingsTypes'

// Visual mode: each switch as a plain question with a short note
export const PLAIN_TOGGLES: Record<SettingsBooleanKey, { question: string; note: string; tint: 'peach' | 'mint' | 'sky' | 'sun' | 'lilac' }> = {
  notificationsEnabled: {
    question: 'Should Athena send me notifications at all?',
    note: 'Turn this off and every message below is switched off too.',
    tint: 'sun',
  },
  criticalAlertNotifications: {
    question: 'Tell me when a critical threat appears?',
    note: 'You hear about the most serious threats as they happen.',
    tint: 'peach',
  },
  caseNotifications: {
    question: 'Tell me when a case is opened or given to me?',
    note: 'A nudge whenever there is new work with your name on it.',
    tint: 'sky',
  },
  systemHealthNotifications: {
    question: 'Tell me when a service is slow or offline?',
    note: 'So a problem does not sit unnoticed.',
    tint: 'mint',
  },
  emailNotifications: {
    question: 'Also send these to my email?',
    note: 'Messages arrive in your inbox as well as in the app.',
    tint: 'lilac',
  },
  autoLogoutWarning: {
    question: 'Warn me before I am signed out?',
    note: 'A short heads up appears just before the timer runs out.',
    tint: 'sun',
  },
  mfaEnabled: {
    question: 'Use two-step sign-in?',
    note: 'After your password you also enter a code. Turning it off also turns off the next question.',
    tint: 'mint',
  },
  requireMfaForSensitiveActions: {
    question: 'Ask for a code again before big administrator actions?',
    note: 'An extra check for important changes. It needs two-step sign-in to be on.',
    tint: 'lilac',
  },
}

export const PLAIN_THEMES: Record<ThemePreference, string> = {
  'Dark Enterprise': 'Dark and calm',
  'High Contrast': 'Extra clear, high contrast',
}
