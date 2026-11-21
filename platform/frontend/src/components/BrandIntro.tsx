import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties } from 'react'

import BrandMark from './BrandMark'

const SEEN_KEY = 'athenasec-intro-seen'
const WORD = ['A', 't', 'h', 'e', 'n', 'a']
const SUFFIX = ['S', 'e', 'c']

type Phase = 'mark' | 'word' | 'fly' | 'done'

function shouldPlay() {
  try {
    return (
      !navigator.webdriver &&
      !window.matchMedia('(prefers-reduced-motion: reduce)').matches &&
      sessionStorage.getItem(SEEN_KEY) === null
    )
  } catch {
    return false
  }
}

/*
  The opening, once per visit: the medallion assembles (disk, then the
  Greek key turning into place, then Athena revealed and a gleam across
  her), slides aside as "AthenaSec" rises letter by letter beside it,
  then the whole lockup flies into the brand pill on the page and the
  curtain lifts. About 2.6 s. Any click or key skips it. Not shown under
  reduced motion or to automated browsers.
*/
function BrandIntro() {
  const [phase, setPhase] = useState<Phase>(() => (shouldPlay() ? 'mark' : 'done'))
  const lockupRef = useRef<HTMLDivElement>(null)
  const wordRef = useRef<HTMLSpanElement>(null)

  // Start with the medallion centred on screen: shift it by half the word's width
  useLayoutEffect(() => {
    if (phase !== 'mark' || !lockupRef.current || !wordRef.current) return
    const gap = parseFloat(getComputedStyle(lockupRef.current).columnGap) || 0
    lockupRef.current.style.setProperty('--centre-shift', `${(wordRef.current.offsetWidth + gap) / 2}px`)
  }, [phase])

  useEffect(() => {
    if (phase === 'done') return undefined

    const finish = () => {
      try {
        sessionStorage.setItem(SEEN_KEY, '1')
      } catch {
        // Storage blocked: the intro simply plays again next visit
      }
      setPhase('done')
    }

    const timers: number[] = []

    if (phase === 'mark') timers.push(window.setTimeout(() => setPhase('word'), 1150))
    if (phase === 'word') timers.push(window.setTimeout(() => setPhase('fly'), 950))
    if (phase === 'fly') {
      // Fly into the brand on the page, if there is one to land on
      const lockup = lockupRef.current
      const target = document.querySelector<HTMLElement>('.auth-logo, .topbar .logo')
      if (lockup && target) {
        const from = lockup.getBoundingClientRect()
        const to = target.getBoundingClientRect()
        const scale = to.height / from.height
        lockup.style.setProperty('--fly-x', `${to.left - from.left}px`)
        lockup.style.setProperty('--fly-y', `${to.top + to.height / 2 - (from.top + from.height / 2)}px`)
        lockup.style.setProperty('--fly-scale', `${Math.max(scale, 0.12)}`)
      }
      timers.push(window.setTimeout(finish, 620))
    }

    const skip = () => finish()
    window.addEventListener('keydown', skip)
    window.addEventListener('pointerdown', skip)

    return () => {
      timers.forEach((timer) => window.clearTimeout(timer))
      window.removeEventListener('keydown', skip)
      window.removeEventListener('pointerdown', skip)
    }
  }, [phase])

  if (phase === 'done') {
    return null
  }

  return (
    <div className={`brand-intro is-${phase}`} aria-hidden="true">
      <div className="brand-intro-lockup" ref={lockupRef}>
        <BrandMark size={128} className="brand-intro-mark" />
        <span className="brand-intro-word" ref={wordRef}>
          {WORD.map((letter, index) => (
            <span key={`w${index}`} style={{ '--i': index } as CSSProperties}>
              {letter}
            </span>
          ))}
          <span className="brand-intro-sec">
            {SUFFIX.map((letter, index) => (
              <span key={`s${index}`} style={{ '--i': WORD.length + index } as CSSProperties}>
                {letter}
              </span>
            ))}
          </span>
        </span>
      </div>
      <p className="brand-intro-skip">Tap or press any key to skip</p>
    </div>
  )
}

export default BrandIntro
