import type { CSSProperties } from 'react'
import { Link } from 'react-router-dom'

import { serviceStatus } from '../data/serviceInventory'
import type { ServiceRecord, ServiceStatus } from '../types/systemHealthTypes'

/*
  The Visual mode's platform picture: a temple whose columns are the
  services AthenaSec stands on. A healthy service stands; a slow or
  unchecked one is cracked; a failed or stopped one is broken.
*/

type ColumnState = 'standing' | 'cracked' | 'broken'

const STATE_BY_STATUS: Record<ServiceStatus, ColumnState> = {
  Running: 'standing',
  Starting: 'cracked',
  Degraded: 'cracked',
  Unverified: 'cracked',
  Failed: 'broken',
  Stopped: 'broken',
}

const PLAIN_STATUS: Record<ServiceStatus, string> = {
  Running: 'Healthy',
  Starting: 'Starting up',
  Degraded: 'Running slow',
  Unverified: 'Not checked yet',
  Failed: 'Down',
  Stopped: 'Stopped',
}

type TempleViewProps = {
  services: ServiceRecord[]
}

function TempleView({ services }: TempleViewProps) {
  const columns = services.map((service) => {
    const status = serviceStatus(service)
    return { service, status, state: STATE_BY_STATUS[status] }
  })
  const standing = columns.filter((column) => column.state === 'standing').length
  const trouble = columns.filter((column) => column.state !== 'standing')

  return (
    <figure className="temple" aria-labelledby="templeCaption">
      <div className="temple-building" style={{ '--n': columns.length } as CSSProperties}>
        <div className="temple-pediment" aria-hidden="true">
          <span>AthenaSec</span>
        </div>
        <div className="temple-entablature" aria-hidden="true" />

        <ul className="temple-columns" aria-label="Services">
          {columns.map(({ service, status, state }, index) => (
            <li key={service.id} className={`temple-column ${state}`} style={{ '--i': index } as CSSProperties}>
              <Link
                to="/app/service-panel?view=health"
                className="temple-column-link"
                aria-label={`${service.name}: ${PLAIN_STATUS[status]}`}
                title={`${service.name}: ${PLAIN_STATUS[status]}`}
              >
                <span className="temple-capital" aria-hidden="true" />
                <span className="temple-shaft" aria-hidden="true">
                  {state === 'cracked' && (
                    <svg className="temple-crack" viewBox="0 0 20 100" preserveAspectRatio="none" focusable="false">
                      <path d="M12 0 L7 22 L13 38 L6 60 L11 74 L8 100" />
                    </svg>
                  )}
                </span>
                {state === 'broken' && <span className="temple-drum" aria-hidden="true" />}
                <span className="temple-name" aria-hidden="true">{service.name}</span>
              </Link>
            </li>
          ))}
        </ul>

        <div className="temple-stylobate" aria-hidden="true" />
      </div>

      <figcaption className="temple-caption" id="templeCaption">
        <strong>
          {standing} of {columns.length} pillars standing.
        </strong>{' '}
        {trouble.length === 0
          ? 'Every service AthenaSec relies on is healthy.'
          : trouble.map(({ service, status }) => `${service.name} is ${PLAIN_STATUS[status].toLowerCase()}`).join('. ') + '.'}
      </figcaption>
    </figure>
  )
}

export default TempleView
