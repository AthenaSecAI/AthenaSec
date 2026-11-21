import { useLocation } from 'react-router-dom'

import { ATHENA_TIPS } from '../data/athenaGuideData'
import { useViewMode } from '../hooks/useViewMode'

import AthenaAvatar from './AthenaAvatar'

/*
  Visual mode only: Athena at the top of each page, saying what the page
  is for. The dashboards have their own larger Athena, so they have no tip.
*/
function AthenaGuide() {
  const { pathname } = useLocation()
  const visual = useViewMode() === 'visual'
  const tip = ATHENA_TIPS[pathname]

  if (!visual || !tip) {
    return null
  }

  return (
    <aside className="athena-guide" aria-label="Athena: what this page is for" key={pathname}>
      <AthenaAvatar size={64} />
      <p className="athena-bubble">
        <span className="athena-name">Athena</span>
        <strong>{tip.title}</strong> {tip.text}
      </p>
    </aside>
  )
}

export default AthenaGuide
