import type { AttackGroup } from '../data/plainLanguageData'

type AttackGlyphProps = {
  group: AttackGroup
  size?: number
}

/*
  One drawn picture per kind of attack, in the same 1.6 stroke as the
  rest of the icon set: a lock being tried, a crown being taken, a
  signal calling out, an eye for anything else. Decorative: the
  headline beside it says the same thing in words.
*/
function AttackGlyph({ group, size = 40 }: AttackGlyphProps) {
  return (
    <span className={`attack-glyph glyph-${group.replace(/\s+/g, '-').toLowerCase()}`} aria-hidden="true">
      <svg viewBox="0 0 32 32" width={size} height={size} focusable="false">
        {group === 'Brute Force' && (
          <>
            <rect x="8" y="14" width="16" height="12" rx="3" />
            <path d="M11 14v-3a5 5 0 0 1 10 0v3" />
            <circle cx="16" cy="19.5" r="1.6" className="fill" />
            <path d="M16 21v2.5" />
            <path className="glyph-motion" d="M3 9l2 1M3 15h2.4M29 9l-2 1M29 15h-2.4" />
          </>
        )}
        {group === 'Privilege Escalation' && (
          <>
            <path d="M6 22l2-11 5 5 3-8 3 8 5-5 2 11z" />
            <path d="M6 26h20" />
            <path className="glyph-motion" d="M16 4v-1.5M12 5l-1-1M20 5l1-1" />
          </>
        )}
        {group === 'Command and Control' && (
          <>
            <rect x="9" y="18" width="14" height="9" rx="2" />
            <path d="M16 18v-5" />
            <circle cx="16" cy="11" r="1.8" className="fill" />
            <path className="glyph-motion" d="M11.5 7.5a6.5 6.5 0 0 1 9 0M8.5 4.5a10.5 10.5 0 0 1 15 0" />
          </>
        )}
        {group === 'Other' && (
          <>
            <path d="M3 16s5-8 13-8 13 8 13 8-5 8-13 8S3 16 3 16z" />
            <circle cx="16" cy="16" r="4" />
            <circle cx="16" cy="16" r="1.4" className="fill" />
          </>
        )}
      </svg>
    </span>
  )
}

export default AttackGlyph
