import type { MouseEvent } from 'react'

import { setViewMode, useViewMode, type ViewMode } from '../hooks/useViewMode'

const MODES: Array<{ value: ViewMode; label: string; hint: string }> = [
  { value: 'technical', label: 'Technical', hint: 'Dense view with identifiers, routes and raw data' },
  { value: 'visual', label: 'Visual', hint: 'Picture-first view in plain language' },
]

type ModeToggleProps = {
  className?: string
}

/*
  Owl (Technical) and Aegis (Visual). A two-option radio group: arrow
  keys move between the options, as for any radio group.
*/
function ModeToggle({ className = '' }: ModeToggleProps) {
  const mode = useViewMode()

  function choose(value: ViewMode, event: MouseEvent<HTMLButtonElement> | null, target?: HTMLElement) {
    const el = event?.currentTarget ?? target
    const rect = el?.getBoundingClientRect()
    setViewMode(value, rect ? { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 } : undefined)
  }

  return (
    <div
      className={`mode-toggle ${className}`.trim()}
      role="radiogroup"
      aria-label="Display mode"
      data-active={mode}
      onKeyDown={(event) => {
        if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key)) {
          return
        }
        event.preventDefault()
        const next = mode === 'technical' ? 'visual' : 'technical'
        const button = event.currentTarget.querySelector<HTMLElement>(`[data-mode-option="${next}"]`)
        button?.focus()
        choose(next, null, button ?? undefined)
      }}
    >
      <span className="mode-toggle-thumb" aria-hidden="true" />
      {MODES.map((option) => (
        <button
          key={option.value}
          type="button"
          role="radio"
          aria-checked={mode === option.value}
          tabIndex={mode === option.value ? 0 : -1}
          title={option.hint}
          data-mode-option={option.value}
          className="mode-toggle-option"
          onClick={(event) => choose(option.value, event)}
        >
          {option.value === 'technical' ? (
            // The owl: two eyes and a brow, the night watch
            <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false">
              <path d="M4 7c2.5 1.6 5 1.6 8 0 3 1.6 5.5 1.6 8 0" />
              <circle cx="8" cy="13" r="3.4" />
              <circle cx="16" cy="13" r="3.4" />
              <circle cx="8" cy="13" r="0.9" className="fill" />
              <circle cx="16" cy="13" r="0.9" className="fill" />
              <path d="m11 17.5 1 1.5 1-1.5" />
            </svg>
          ) : (
            // The aegis: a round shield with concentric rings
            <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false">
              <circle cx="12" cy="12" r="8.5" />
              <circle cx="12" cy="12" r="5" />
              <circle cx="12" cy="12" r="1.4" className="fill" />
            </svg>
          )}
          <span>{option.label}</span>
        </button>
      ))}
    </div>
  )
}

export default ModeToggle
