import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'

import { AuthEmblem } from '../components/AuthDecor'
import BrandMark from '../components/BrandMark'
import type { MfaPageProps } from '../types/mfaTypes'

const CODE_LENGTH = 6

function MfaPage({ onVerify, accountEmail }: MfaPageProps) {
  const [digits, setDigits] = useState<string[]>(
    Array(CODE_LENGTH).fill(''),
  )
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const inputRefs = useRef<Array<HTMLInputElement | null>>([])

  /*
    One digit when typing; several when the code is pasted or
    autofilled (autocomplete="one-time-code"). Several digits fill
    this box and the ones after it. There is no maxLength because the
    browser would cut a pasted code down to its first digit.
  */
  function updateDigit(index: number, value: string) {
    let incoming = value.replace(/\D/g, '')

    /*
      Letters, spaces and symbols are ignored. Returning without a
      state change lets React put the box back to its current digit;
      otherwise a stray key on a filled (selected) box would clear it.
      An empty value is a real deletion and falls through.
    */
    if (value !== '' && incoming === '') {
      return
    }
    const updatedDigits = [...digits]
    const current = digits[index]

    // Typed into a filled box without the old digit selected: keep the new one.
    if (current && incoming.length === 2 && incoming.includes(current)) {
      incoming = incoming.startsWith(current) ? incoming[1] : incoming[0]
    }

    if (incoming.length <= 1) {
      updatedDigits[index] = incoming

      setDigits(updatedDigits)
      setError('')

      if (incoming && index < CODE_LENGTH - 1) {
        inputRefs.current[index + 1]?.focus()
      }
      return
    }

    const spread = incoming.slice(0, CODE_LENGTH - index).split('')

    spread.forEach((digit, offset) => {
      updatedDigits[index + offset] = digit
    })

    setDigits(updatedDigits)
    setError('')

    const nextEmpty = updatedDigits.findIndex((digit) => digit === '')
    inputRefs.current[nextEmpty === -1 ? CODE_LENGTH - 1 : nextEmpty]?.focus()
  }

  function handleKeyDown(
    index: number,
    event: React.KeyboardEvent<HTMLInputElement>,
  ) {
    if (
      event.key === 'Backspace' &&
      event.currentTarget.value === '' &&
      index > 0
    ) {
      inputRefs.current[index - 1]?.focus()
    }
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()

    const code = digits.join('')

    if (code.length !== CODE_LENGTH) {
      setError('Please enter all 6 digits')
      return
    }

    if (submitting) {
      return
    }

    setSubmitting(true)
    const failure = await onVerify(code)
    setSubmitting(false)

    if (failure) {
      setError(failure)
      setDigits(Array(CODE_LENGTH).fill(''))
      inputRefs.current[0]?.focus()
    }
  }

  return (
    /* Reading order matches the layout at every width: the form, then the decorative emblem. */
    <div className="auth-split mfa-split" id="mfaView">
      <main className="auth-panel" aria-labelledby="mfaTitle">
        <div className="auth-panel-inner">
          <div className="auth-logo">
            <BrandMark size={40} />
            <span className="auth-wordmark">AthenaSec</span>
          </div>

          <Link className="auth-back" to="/login">
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              aria-hidden="true"
              focusable="false"
            >
              <path d="m15 18-6-6 6-6" />
            </svg>
            Use a different account
          </Link>

          <h1 className="auth-title" id="mfaTitle">
            Enter your 6-digit code
          </h1>
          <p className="auth-lead">
            Open your authenticator app and enter the code for AthenaSec.
          </p>

          <form className="auth-form" id="mfaForm" onSubmit={handleSubmit}>
            {error && (
              <p className="auth-error" id="mfaError" role="alert">
                {error}
              </p>
            )}

            <fieldset className="code-fieldset">
              <legend className="visually-hidden">Authentication code</legend>

              <div className="code-row">
                {digits.map((digit, index) => (
                  <input
                    key={index}
                    ref={(element) => {
                      inputRefs.current[index] = element
                    }}
                    className={digit ? 'code filled' : 'code'}
                    name={`code-${index + 1}`}
                    inputMode="numeric"
                    autoComplete={index === 0 ? 'one-time-code' : 'off'}
                    aria-label={`Digit ${index + 1} of ${CODE_LENGTH}`}
                    value={digit}
                    onChange={(event) => updateDigit(index, event.target.value)}
                    onFocus={(event) => event.currentTarget.select()}
                    onKeyDown={(event) => handleKeyDown(index, event)}
                    data-mfa-digit
                  />
                ))}
              </div>
            </fieldset>

            <button className="btn primary auth-submit" type="submit" disabled={submitting}>
              {submitting ? 'Verifying…' : 'Verify and sign in'}
            </button>

          </form>

          <dl className="mfa-account">
            <div>
              <dt>Account</dt>
              <dd className="mono">{accountEmail}</dd>
            </div>
            <div>
              <dt>Device</dt>
              <dd>Web console</dd>
            </div>
          </dl>

        </div>
      </main>

      <AuthEmblem />
    </div>
  )
}

export default MfaPage