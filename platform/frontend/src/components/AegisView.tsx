import type { CSSProperties } from 'react'

import type { AttackMap, MapPath } from '../data/attackPathData'
import { PLAIN_ATTACK } from '../data/plainLanguageData'
import type { PathStatus, PathZone } from '../types/attackPathTypes'
import { statusTone } from '../utils/statusTone'

import BrandMark from './BrandMark'

/*
  The Visual mode's attack picture: Athena's aegis. Four rings from the
  outside world to the analyst's own devices; each attack sits on the
  deepest ring it reached, so the closer a marker is to the mark at the
  centre, the further it got. Same data as the attack-path map.
*/

const SIZE = 600
const CENTRE = SIZE / 2
const START_RADIUS = 330

const RINGS: Array<{ zone: PathZone; radius: number; label: string }> = [
  { zone: 'Internet', radius: 270, label: 'Outside world' },
  { zone: 'Perimeter', radius: 222, label: 'Front gate' },
  { zone: 'Internal', radius: 174, label: 'Inside the network' },
  { zone: 'Endpoints', radius: 126, label: 'Your devices' },
]

const RADIUS_BY_ZONE = Object.fromEntries(RINGS.map((ring) => [ring.zone, ring.radius])) as Record<PathZone, number>

const STATUS_WORDS: Record<PathStatus, string> = {
  active: 'Still trying',
  contained: 'Contained',
  blocked: 'Stopped',
  closed: 'Closed',
}

// Where the attack got to: the last node before the first edge it never crossed
function deepestZone(path: MapPath): PathZone {
  let zone = path.edges[0]?.from.zone ?? 'Internet'
  for (const edge of path.edges) {
    if (edge.unreached) break
    zone = edge.to.zone
  }
  return zone
}


type AegisViewProps = {
  map: AttackMap
  selectedId: string
  onSelect: (alertId: string) => void
  describedBy?: string
}

function AegisView({ map, selectedId, onSelect, describedBy }: AegisViewProps) {
  const count = (status: PathStatus) => map.paths.filter((path) => path.status === status).length
  const moving = count('active')

  const markers = map.paths.map((path, index) => {
    const zone = deepestZone(path)
    const radius = RADIUS_BY_ZONE[zone]
    // Spread the attacks around the shield, clear of the top and bottom where tags would collide
    const angle = (-120 + (index * 360) / map.paths.length) * (Math.PI / 180)
    const point = (r: number) => ({ x: CENTRE + r * Math.cos(angle), y: CENTRE + r * Math.sin(angle) })
    const at = point(radius)
    const from = point(START_RADIUS)
    const inner = RINGS.find((ring) => ring.radius < radius)
    return { path, zone, at, from, next: inner ? point(inner.radius) : null, index }
  })

  return (
    <figure className="aegis" aria-describedby={describedBy}>
      <div className="aegis-stage">
        <div className="aegis-gaze" aria-hidden="true" />

        <svg className="aegis-rings" viewBox={`0 0 ${SIZE} ${SIZE}`} aria-hidden="true" focusable="false">
          <defs>
            {RINGS.map((ring) => (
              <path
                key={ring.zone}
                id={`aegis-arc-${ring.zone}`}
                d={`M ${CENTRE - ring.radius} ${CENTRE} A ${ring.radius} ${ring.radius} 0 0 1 ${CENTRE + ring.radius} ${CENTRE}`}
              />
            ))}
          </defs>

          <circle className="aegis-rim" cx={CENTRE} cy={CENTRE} r={290} />
          <g className="aegis-rim-ticks">
            <circle cx={CENTRE} cy={CENTRE} r={290} />
          </g>

          {RINGS.map((ring, index) => (
            <g key={ring.zone} className="aegis-ring" style={{ '--i': index } as CSSProperties}>
              <circle cx={CENTRE} cy={CENTRE} r={ring.radius} />
              <text className="aegis-ring-label" dy="-8">
                <textPath href={`#aegis-arc-${ring.zone}`} startOffset="50%" textAnchor="middle">
                  {ring.label}
                </textPath>
              </text>
            </g>
          ))}

          {markers
            .filter((marker) => marker.path.status === 'active' && marker.next)
            .map((marker) => (
              <line
                key={marker.path.alert.id}
                className="aegis-thread"
                x1={marker.at.x}
                y1={marker.at.y}
                x2={marker.next!.x}
                y2={marker.next!.y}
              />
            ))}

          <circle className="aegis-core" cx={CENTRE} cy={CENTRE} r={44} />
        </svg>

        <div className="aegis-owl" aria-hidden="true">
          <BrandMark size={44} />
        </div>

        <ul className="aegis-markers" aria-label="Attacks on the shield">
          {markers.map(({ path, at, from, index }) => {
            const style = {
              left: `${(at.x / SIZE) * 100}%`,
              top: `${(at.y / SIZE) * 100}%`,
              '--from-x': `${((from.x - at.x) / SIZE) * 100}cqw`,
              '--from-y': `${((from.y - at.y) / SIZE) * 100}cqw`,
              '--i': index,
            } as CSSProperties
            // Tags read outward: left of the left half, right of the right half
            const flip = at.x < CENTRE - 4

            return (
              <li key={path.alert.id} className="aegis-marker-slot" style={style}>
                <button
                  type="button"
                  className={`aegis-marker ${path.status} sev-${statusTone(path.alert.severity)}${flip ? ' flip' : ''}`}
                  aria-pressed={path.alert.id === selectedId}
                  aria-label={`${path.alert.attackType}, ${path.alert.severity}, ${path.statusLabel}`}
                  data-path-id={path.alert.id}
                  onClick={() => onSelect(path.alert.id)}
                >
                  <span className="aegis-dot" aria-hidden="true" />
                  <span className="aegis-tag" aria-hidden="true">
                    <strong>{PLAIN_ATTACK[path.alert.attackGroup].short}</strong>
                    <span>{STATUS_WORDS[path.status]}</span>
                  </span>
                </button>
              </li>
            )
          })}
        </ul>
      </div>

      <figcaption className="aegis-caption">
        <strong>{moving === 0 ? 'Nothing is getting through.' : `${moving} ${moving === 1 ? 'attack is' : 'attacks are'} still moving.`}</strong>{' '}
        {[
          count('contained') > 0 && `${count('contained')} contained`,
          count('blocked') > 0 && `${count('blocked')} stopped before reaching your devices`,
          count('closed') > 0 && `${count('closed')} closed`,
        ]
          .filter(Boolean)
          .join(', ')}
        {map.paths.length > moving ? '.' : ''} The closer to the centre, the further an attack got.
        <span className="aegis-hint"> Tap a dot to see that attack below.</span>
      </figcaption>
    </figure>
  )
}

export default AegisView
