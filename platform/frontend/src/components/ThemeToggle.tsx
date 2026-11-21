import { setTheme, useTheme } from '../hooks/useViewMode'

type ThemeToggleProps = {
  className?: string
}

/*
  Dark or light, for either mode. One button: it names the theme it
  switches to, and its icon is the sky that theme brings (moon or sun).
*/
function ThemeToggle({ className = '' }: ThemeToggleProps) {
  const theme = useTheme()
  const next = theme === 'dark' ? 'light' : 'dark'

  return (
    <button
      type="button"
      className={`theme-toggle ${className}`.trim()}
      data-theme-now={theme}
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
      onClick={(event) => {
        const rect = event.currentTarget.getBoundingClientRect()
        setTheme(next, { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 })
      }}
    >
      <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" focusable="false">
        {/* The sun: shown in the dark theme, where it leads to light */}
        <g className="theme-sun">
          <circle cx="12" cy="12" r="4" />
          <path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4" />
        </g>
        {/* The moon: shown in the light theme */}
        <path className="theme-moon" d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z" />
      </svg>
    </button>
  )
}

export default ThemeToggle
