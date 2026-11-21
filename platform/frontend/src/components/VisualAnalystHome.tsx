import type { CSSProperties } from 'react'
import { Link } from 'react-router-dom'

import type { AttackMap } from '../data/attackPathData'
import { PLAIN_ATTACK, PLAIN_SEVERITY, plainPlace } from '../data/plainLanguageData'
import type { DecisionItem } from '../types/analystDashboardTypes'
import type { PathStatus } from '../types/attackPathTypes'
import type { SearchNavigationState } from '../types/searchTypes'
import { statusTone } from '../utils/statusTone'

import AegisView from './AegisView'
import AttackGlyph from './AttackGlyph'
import AthenaAvatar, { type AthenaMood } from './AthenaAvatar'

type VisualAnalystHomeProps = {
  map: AttackMap
  queue: DecisionItem[]
  userName: string
  selectedId: string
  onSelect: (alertId: string) => void
}

const STORY_WORDS: Record<PathStatus, string> = {
  active: 'Still trying',
  contained: 'Contained',
  blocked: 'Stopped',
  closed: 'Closed',
}

function greeting() {
  const hour = new Date().getHours()
  return hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening'
}

const highlight = (alertId: string): SearchNavigationState => ({ highlight: alertId })

/*
  Visual mode's analyst home: a few big answers instead of a console.
  Athena says the one thing that matters, three tiles answer "what needs
  me, what was handled, are my devices safe", then the shield and today's
  story. Every figure is counted from the same records as Technical mode.
*/
function VisualAnalystHome({ map, queue, userName, selectedId, onSelect }: VisualAnalystHomeProps) {
  const active = map.paths.filter((path) => path.status === 'active').length
  const handled = map.paths.length - active
  const devices = map.nodes.filter((node) => node.zone === 'Endpoints')
  const safeDevices = devices.filter((node) => node.health !== 'At risk').length
  const waiting = queue.length

  const mood: AthenaMood = waiting === 0 && active === 0 ? 'happy' : active > 0 ? 'alert' : 'calm'

  const selected = map.paths.find((path) => path.alert.id === selectedId) ?? map.paths[0]

  const tiles = [
    {
      key: 'waiting',
      value: waiting,
      label: waiting === 1 ? 'threat is waiting for you' : 'threats are waiting for you',
      action: waiting === 0 ? 'See all threats' : 'Take a look',
      to: '/app/alerts',
      icon: 'hand',
    },
    {
      key: 'handled',
      value: handled,
      label: handled === 1 ? 'attack stopped or handled' : 'attacks stopped or handled',
      action: 'See what was done',
      to: '/app/incident',
      icon: 'shield',
    },
    {
      key: 'devices',
      value: `${safeDevices}/${devices.length}`,
      label: 'of your devices are safe',
      action: 'See the threats',
      to: '/app/alerts',
      icon: 'device',
    },
  ]

  return (
    <div className="vhome">
      <section className="vhome-hero" aria-labelledby="vhomeHello">
        <AthenaAvatar mood={mood} size={150} />
        <div className="vhome-speech">
          <span className="athena-name">Athena</span>
          <h1 id="vhomeHello">
            {greeting()}, {userName}.
          </h1>
          <p>
            {waiting === 0 && active === 0
              ? 'All quiet. Every attack today was stopped or handled, and nothing needs you.'
              : waiting === 0
                ? `${active} ${active === 1 ? 'attack is' : 'attacks are'} still trying, but nothing needs your decision yet. I am watching.`
                : `${waiting} ${waiting === 1 ? 'threat needs' : 'threats need'} your decision. I have handled ${handled === 1 ? 'one other' : `the other ${handled}`}.`}
          </p>
          <Link className="btn primary vhome-cta" to="/app/alerts">
            {waiting === 0 ? 'See today’s threats' : `Review ${waiting} ${waiting === 1 ? 'threat' : 'threats'}`}
            <span aria-hidden="true" className="vhome-cta-arrow">→</span>
          </Link>
        </div>
      </section>

      <ul className="vhome-tiles" aria-label="Today in numbers">
        {tiles.map((tile, index) => (
          <li key={tile.key} style={{ '--i': index } as CSSProperties}>
            <Link to={tile.to} className={`vtile vtile-${tile.key}`}>
              <span className="vtile-icon" aria-hidden="true">
                <svg viewBox="0 0 32 32" width="30" height="30" focusable="false">
                  {tile.icon === 'hand' && (
                    <path d="M11 17V8.5a2 2 0 0 1 4 0V15m0-7.5V6.5a2 2 0 0 1 4 0V15m0-6a2 2 0 0 1 4 0v8.5c0 5-3 9-8 9-4 0-6-2-8-5l-3-5a2 2 0 0 1 3.4-2L11 17" />
                  )}
                  {tile.icon === 'shield' && (
                    <>
                      <path d="M16 4l10 4v7c0 7-4.5 11.5-10 13-5.5-1.5-10-6-10-13V8z" />
                      <path d="M11 16l3.5 3.5L21.5 12" />
                    </>
                  )}
                  {tile.icon === 'device' && (
                    <>
                      <rect x="5" y="7" width="22" height="14" rx="2" />
                      <path d="M3 25h26M13 21v4M19 21v4" />
                    </>
                  )}
                </svg>
              </span>
              <strong className="vtile-value">{tile.value}</strong>
              <span className="vtile-label">{tile.label}</span>
              <span className="vtile-action">
                {tile.action} <span aria-hidden="true">→</span>
              </span>
            </Link>
          </li>
        ))}
      </ul>

      <div className="vhome-lower">
        <section className="card vhome-shield" aria-labelledby="vshieldTitle">
          <h2 id="vshieldTitle">How far attacks got today</h2>
          <AegisView map={map} selectedId={selected.alert.id} onSelect={onSelect} />
          <div className="vhome-picked" aria-live="polite">
            <AttackGlyph group={selected.alert.attackGroup} size={30} />
            <p>
              <strong>{PLAIN_ATTACK[selected.alert.attackGroup].headline}</strong>
              <span>
                {STORY_WORDS[selected.status]} · {PLAIN_SEVERITY[selected.alert.severity]}
              </span>
            </p>
            <Link className="btn" to="/app/alerts" state={highlight(selected.alert.id)}>
              Tell me more
            </Link>
          </div>
        </section>

        <section className="card vhome-story" aria-labelledby="vstoryTitle">
          <h2 id="vstoryTitle">Today’s story</h2>
          <ol className="vstory">
            {[...map.paths]
              .sort((a, b) => b.alert.time.localeCompare(a.alert.time))
              .map((path) => (
                <li key={path.alert.id} className={`vstory-item ${path.status}`}>
                  <AttackGlyph group={path.alert.attackGroup} size={26} />
                  <span className="vstory-text">
                    <strong>{PLAIN_ATTACK[path.alert.attackGroup].headline}</strong>
                    <span>
                      {path.alert.time} on {plainPlace(path.alert.endpoint)}
                    </span>
                  </span>
                  <span className={`vstory-state ${path.status === 'active' ? statusTone(path.alert.severity) : 'ok'}`}>
                    {STORY_WORDS[path.status]}
                  </span>
                </li>
              ))}
          </ol>
        </section>
      </div>
    </div>
  )
}

export default VisualAnalystHome
