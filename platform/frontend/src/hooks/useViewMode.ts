import { useSyncExternalStore } from 'react'

/*
  Two independent display choices, both on <html> so plain CSS can follow
  them, both kept in localStorage so they survive reloads and sign-out:

  - mode:  Technical (dense, identifiers) or Visual (pictures, plain words)
  - theme: dark or light

  Four looks in all. Every switch is revealed as a circle growing from
  the control that made it.
*/
export type ViewMode = 'technical' | 'visual'
export type Theme = 'dark' | 'light'

type Origin = { x: number; y: number }

function createSetting<T extends string>(key: string, attribute: 'mode' | 'theme', values: readonly T[], fallback: T) {
  const listeners = new Set<() => void>()

  function readStored(): T {
    try {
      const stored = localStorage.getItem(key)
      return values.includes(stored as T) ? (stored as T) : fallback
    } catch {
      return fallback
    }
  }

  let current = readStored()

  function commit(value: T) {
    current = value
    document.documentElement.dataset[attribute] = value
    syncThemeColor()

    try {
      localStorage.setItem(key, value)
    } catch {
      // Storage blocked: the choice still applies for this visit
    }

    listeners.forEach((listener) => listener())
  }

  return {
    get: () => current,
    // Re-read after localStorage was cleared elsewhere (sign-out keeps it; tests clear it)
    init() {
      current = readStored()
      document.documentElement.dataset[attribute] = current
    },
    set(value: T, origin?: Origin) {
      if (value !== current) {
        reveal(() => commit(value), origin)
      }
    },
    subscribe(listener: () => void) {
      listeners.add(listener)
      return () => {
        listeners.delete(listener)
      }
    },
  }
}

const modeSetting = createSetting<ViewMode>('athenasec-view-mode', 'mode', ['technical', 'visual'], 'technical')
const themeSetting = createSetting<Theme>('athenasec-theme', 'theme', ['dark', 'light'], 'dark')

// The browser's own chrome (address bar on phones) follows the page ground
const GROUND: Record<ViewMode, Record<Theme, string>> = {
  technical: { dark: '#0C0E14', light: '#F4F6FA' },
  visual: { dark: '#0B1020', light: '#ECEEF1' },
}

function syncThemeColor() {
  document
    .querySelector('meta[name="theme-color"]')
    ?.setAttribute('content', GROUND[modeSetting.get()][themeSetting.get()])
}

function reveal(change: () => void, origin?: Origin) {
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches

  if (!document.startViewTransition || reduced) {
    change()
    return
  }

  const root = document.documentElement
  const x = origin?.x ?? window.innerWidth / 2
  const y = origin?.y ?? 0
  const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y))
  root.style.setProperty('--reveal-x', `${x}px`)
  root.style.setProperty('--reveal-y', `${y}px`)
  root.style.setProperty('--reveal-r', `${radius}px`)

  document.startViewTransition(change)
}

// Before React renders, so the first paint is already right
modeSetting.init()
themeSetting.init()
syncThemeColor()

export const setViewMode = (mode: ViewMode, origin?: Origin) => modeSetting.set(mode, origin)
export const setTheme = (theme: Theme, origin?: Origin) => themeSetting.set(theme, origin)

export function useViewMode(): ViewMode {
  return useSyncExternalStore(modeSetting.subscribe, modeSetting.get, () => 'technical')
}

export function useTheme(): Theme {
  return useSyncExternalStore(themeSetting.subscribe, themeSetting.get, () => 'dark')
}
