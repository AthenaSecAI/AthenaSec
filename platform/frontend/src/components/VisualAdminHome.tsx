import type { CSSProperties } from 'react'
import { Link } from 'react-router-dom'

import { serviceStatus } from '../data/serviceInventory'
import type { AdminTask, PostureItem } from '../types/adminDashboardTypes'
import type { SearchNavigationState } from '../types/searchTypes'
import type { ServiceRecord } from '../types/systemHealthTypes'

import AthenaAvatar, { type AthenaMood } from './AthenaAvatar'
import TempleView from './TempleView'

type VisualAdminHomeProps = {
  posture: PostureItem[]
  tasks: AdminTask[]
  services: ServiceRecord[]
}

// Everyday words for the four platform figures, keyed by the page they open
const TILE_WORDS: Record<string, { label: string; action: string; icon: string }> = {
  'service-panel': { label: 'services healthy', action: 'Check their health', icon: 'pulse' },
  'response-policies': { label: 'actions I am allowed to take', action: 'See my rules', icon: 'rules' },
  'user-management': { label: 'people use two-step sign-in', action: 'See people', icon: 'people' },
  'audit-logs': { label: 'of changes are kept in the history', action: 'Open the history', icon: 'book' },
}

const TILE_ICONS: Record<string, string> = {
  pulse: 'M3 16h6l3-7 5 14 3-7h9',
  rules: 'M8 5h16v22H8zM12 11h8M12 16h8M12 21h5',
  people: 'M11 15a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM3 26c0-4.5 3.6-7 8-7s8 2.5 8 7M22 14a3.5 3.5 0 1 0 0-7M24 19c3 .5 5 2.8 5 7',
  book: 'M5 6c4-1.5 7.5-1 11 1.5C19.5 5 23 4.5 27 6v19c-4-1.5-7.5-1-11 1.5C12.5 24 9 23.5 5 25zM16 7.5v19',
}

const recordLink = (recordId: string): SearchNavigationState => ({ highlight: recordId })

function greeting() {
  const hour = new Date().getHours()
  return hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening'
}

/*
  Visual mode's administrator home: Athena's summary, four friendly
  figures, the temple of services and the short list of things only an
  administrator can do. Same figures as the Technical dashboard.
*/
function VisualAdminHome({ posture, tasks, services }: VisualAdminHomeProps) {
  const down = services.filter((service) => ['Failed', 'Stopped'].includes(serviceStatus(service))).length
  const mood: AthenaMood = down > 0 ? 'alert' : tasks.length === 0 ? 'happy' : 'calm'

  return (
    <div className="vhome">
      <section className="vhome-hero" aria-labelledby="vadminHello">
        <AthenaAvatar mood={mood} size={150} />
        <div className="vhome-speech">
          <span className="athena-name">Athena</span>
          <h1 id="vadminHello">{greeting()}.</h1>
          <p>
            {tasks.length === 0
              ? 'Everything is set up and nothing needs an administrator right now.'
              : `${tasks.length} ${tasks.length === 1 ? 'thing needs' : 'things need'} an administrator. Everything else is running on its own.`}
          </p>
          {tasks.length > 0 && (
            <a className="btn primary vhome-cta" href="#vadminTasks">
              Show me <span aria-hidden="true" className="vhome-cta-arrow">→</span>
            </a>
          )}
        </div>
      </section>

      <ul className="vhome-tiles four" aria-label="AthenaSec in numbers">
        {posture.map((item, index) => {
          const words = TILE_WORDS[item.page] ?? { label: item.label, action: 'Open', icon: 'pulse' }
          return (
            <li key={item.page} style={{ '--i': index } as CSSProperties}>
              <Link to={`/app/${item.page}${item.view ? `?view=${item.view}` : ''}`} className={`vtile vtile-${item.page}`}>
                <span className="vtile-icon" aria-hidden="true">
                  <svg viewBox="0 0 32 32" width="30" height="30" focusable="false">
                    <path d={TILE_ICONS[words.icon]} />
                  </svg>
                </span>
                <strong className="vtile-value">
                  {item.value}
                  {item.total && <span className="vtile-total">{item.total}</span>}
                </strong>
                <span className="vtile-label">{words.label}</span>
                <span className="vtile-action">
                  {words.action} <span aria-hidden="true">→</span>
                </span>
              </Link>
            </li>
          )
        })}
      </ul>

      <section className="card key temple-card" aria-labelledby="templeTitle">
        <h2 id="templeTitle">What AthenaSec stands on</h2>
        <TempleView services={services} />
      </section>

      <section className="card vhome-tasks" id="vadminTasks" aria-labelledby="vtasksTitle">
        <h2 id="vtasksTitle">Only you can do these</h2>
        {tasks.length === 0 ? (
          <p className="dash-empty">Nothing right now. Enjoy the quiet.</p>
        ) : (
          <ul className="vtask-list">
            {tasks.map((task) => (
              <li key={task.id} className={`vtask ${task.tone}`}>
                <span className="vtask-dot" aria-hidden="true" />
                <span className="vtask-text">{task.text}</span>
                <Link
                  className="btn"
                  to={`/app/${task.page}${task.view ? `?view=${task.view}` : ''}`}
                  state={recordLink(task.recordId)}
                  aria-label={`${task.linkLabel}: ${task.text}`}
                >
                  {task.linkLabel}
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}

export default VisualAdminHome
