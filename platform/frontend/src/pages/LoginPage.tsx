import { useState } from 'react'

import { AuthEmblem, AuthIcon } from '../components/AuthDecor'
import BrandMark from '../components/BrandMark'
import type { LoginPageProps } from '../types/loginTypes'

function LoginPage({ onSignIn }: LoginPageProps) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()

    if (submitting) {
      return
    }

    setSubmitting(true)
    const failure = await onSignIn(email, password)
    setSubmitting(false)
    setError(failure ?? '')
  }

  return (
    /*
      DOM order is the reading order at every width: the sign-in form,
      then the decorative emblem (hidden on phones).
    */
    <div className="auth-split login-split" id="loginView">
      <main className="auth-panel" aria-labelledby="loginTitle">
        <div className="auth-stack">
        {/* Tagline above the sign-in box (login page only) */}
        <p className="auth-tagline">
          <span>Smarter Security</span> <span>With a Faster Response.</span>
        </p>
        <div className="auth-panel-inner">
          <div className="auth-logo">
            <BrandMark size={40} />
            <span className="auth-wordmark">AthenaSec</span>
          </div>

          <h1 className="auth-title" id="loginTitle">
            Sign in to the SOC console
          </h1>
          <p className="auth-lead">
            Two-factor authentication is required for every account.
          </p>

          <form className="auth-form" id="loginForm" onSubmit={handleSubmit}>
            {error && (
              <p className="auth-error" id="loginError" role="alert">
                {error}
              </p>
            )}

            <div className="auth-field">
              <label className="auth-label" htmlFor="loginEmail">
                Work email
              </label>
              <div className="auth-input-wrap">
              <AuthIcon kind="user" />
              <input
                className="auth-input"
                id="loginEmail"
                name="email"
                type="email"
                placeholder="name@company.com…"
                value={email}
                onChange={(event) => {
                  setEmail(event.target.value)
                  setError('')
                }}
                autoComplete="username"
                spellCheck={false}
                required
              />
              </div>
            </div>

            <div className="auth-field">
              <label className="auth-label" htmlFor="loginPassword">
                Password
              </label>
              <div className="auth-input-wrap">
              <AuthIcon kind="lock" />
              <input
                className="auth-input"
                id="loginPassword"
                name="password"
                type="password"
                placeholder="Enter your password…"
                value={password}
                onChange={(event) => {
                  setPassword(event.target.value)
                  setError('')
                }}
                autoComplete="current-password"
                required
              />
              </div>
            </div>

            <button
              className="btn primary auth-submit login-submit"
              type="submit"
              disabled={submitting}
            >
              {submitting ? 'Checking…' : 'Sign in'}
            </button>
          </form>

        </div>
        </div>
      </main>

      <AuthEmblem />
    </div>
  )
}

export default LoginPage