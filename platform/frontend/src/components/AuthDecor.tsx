/*
  Shared pieces of the sign-in screens (login, two-factor code, authenticator
  setup, new password): the large AthenaSec emblem on the right and the small
  icon cell at the start of each square input.
*/

// Decorative: tinted with CSS (mask-image), so it follows the site's purple
export function AuthEmblem() {
  return <div className="auth-emblem" aria-hidden="true" />
}

type AuthIconProps = {
  kind: 'user' | 'lock' | 'key'
}

export function AuthIcon({ kind }: AuthIconProps) {
  return (
    <span className="auth-input-icon" aria-hidden="true">
      <svg width="18" height="18" viewBox="0 0 24 24" focusable="false">
        {kind === 'user' && (
          <>
            <circle cx="12" cy="8" r="4" />
            <path d="M4 21c0-4.4 3.6-7 8-7s8 2.6 8 7z" />
          </>
        )}
        {kind === 'lock' && (
          <>
            <rect x="5" y="10" width="14" height="11" rx="1.5" />
            <path className="auth-icon-line" d="M8 10V7a4 4 0 0 1 8 0v3" />
          </>
        )}
        {kind === 'key' && (
          <>
            <circle cx="8" cy="12" r="4" />
            <path className="auth-icon-line" d="M12 12h9M18 12v3M15 12v2" />
          </>
        )}
      </svg>
    </span>
  )
}
