import { useState } from 'react'

import { toServiceRecord } from '../api/adapters'
import type { ApiSystemHealth } from '../api/apiTypes'
import { api } from '../api/client'
import { useLiveData } from '../api/liveDataContext'
import { CONSOLES, memoryPercent, percentText } from '../data/servicePanel'
import { SERVICE_GROUPS, attentionServices, isHealthy, probe, serviceStatus } from '../data/serviceInventory'
import { CONSOLE_OF_CHECK, PLAIN_HEALTH, TAB_ICONS, TONE_WORDS } from '../data/visualHealthData'
import { useAdminState } from '../hooks/useAdminState'
import type { ConsoleKey } from '../types/servicePanelTypes'
import type { ServiceRecord } from '../types/systemHealthTypes'

import PlainIcon from './PlainIcon'
import TempleView from './TempleView'

export type VisualHealthView = 'overview' | 'health' | ConsoleKey

type PictureTab = {
  value: VisualHealthView
  label: string
  tone: 'ok' | 'caution' | 'danger' | 'neutral'
}

type VisualHealthProps = {
  tabs: PictureTab[]
  view: VisualHealthView
  onSelect: (view: VisualHealthView) => void
  // Why each console tab looks the way it does, in the Service Panel's own words
  consoleStatus: Record<ConsoleKey, { word: string; tone: PictureTab['tone'] }>
}

/*
  Visual mode's Health page: picture buttons for the views, then the temple,
  a friendly card for each service that is not healthy, and a calm list of
  the healthy ones. Technical detail lives in disclosures.
*/
function VisualHealth({ tabs, view, onSelect, consoleStatus }: VisualHealthProps) {
  const { services, servicePanel, updateServices } = useAdminState()
  const isLive = useLiveData().mode === 'live'
  const [checking, setChecking] = useState<string[]>([])
  const [message, setMessage] = useState('')

  const trouble = attentionServices(services)
  const healthy = services.filter(isHealthy)

  async function liveCheck(onlyId?: string) {
    try {
      const health = await api<ApiSystemHealth>('/system/health')
      const fresh = health.services.map(toServiceRecord)

      updateServices(
        (current) => (onlyId ? current.map((item) => (item.id === onlyId ? (fresh.find((next) => next.id === onlyId) ?? item) : item)) : fresh),
        onlyId ? 'check' : 'check-all',
      )
      setMessage('Checked. The list is up to date.')
    } catch (error) {
      setMessage(`Could not check: ${error instanceof Error ? error.message : 'the backend could not be reached.'}`)
    }
  }

  // Only the detection pipeline can be probed; the security stack is a snapshot from the Overview
  function check(service?: ServiceRecord) {
    const ids = service ? [service.id] : services.filter((item) => item.group === 'pipeline').map((item) => item.id)

    if (ids.length === 0 || checking.length > 0) {
      return
    }

    setChecking(ids)
    setMessage(service ? `Checking ${service.name}…` : 'Checking everything…')

    const finish = () => {
      setChecking([])
      setMessage((current) => (current.startsWith('Could not') ? current : 'Checked. The list is up to date.'))
    }

    if (isLive) {
      void liveCheck(service?.id).then(finish)
      return
    }

    window.setTimeout(() => {
      updateServices(
        (current) => current.map((item) => (ids.includes(item.id) ? probe(item, Math.floor(Math.random() * 41) - 20) : item)),
        service ? 'check' : 'check-all',
      )
      finish()
    }, 700)
  }

  const canCheck = services.some((item) => item.group === 'pipeline')

  const renderCard = (service: ServiceRecord) => {
    const status = serviceStatus(service)
    const plain = PLAIN_HEALTH[status]
    const target = service.check ? CONSOLE_OF_CHECK[service.check.key] : undefined
    const busy = checking.includes(service.id)

    return (
      <li key={service.id} className={`vh-card vh-${plain.tone}`} data-service={service.id}>
        <span className="vh-card-icon" aria-hidden="true">
          <PlainIcon name={plain.icon} size={28} />
        </span>
        <div className="vh-card-text">
          <h3>{service.name}</h3>
          <p className="vh-word">{plain.word}</p>
          <p>{plain.says}</p>

          <details className="vh-details">
            <summary>Technical details</summary>
            <dl>
              <div>
                <dt>Kind</dt>
                <dd>{service.category}</dd>
              </div>
              <div>
                <dt>Version</dt>
                <dd>{service.version}</dd>
              </div>
              <div>
                <dt>Address</dt>
                <dd>{service.endpoint}</dd>
              </div>
              <div>
                <dt>Last checked</dt>
                <dd>{service.lastCheck}</dd>
              </div>
              <div>
                <dt>Running for</dt>
                <dd>{service.uptime}</dd>
              </div>
              {service.latency !== null && (
                <div>
                  <dt>Answer time</dt>
                  <dd>{service.latency} ms</dd>
                </div>
              )}
            </dl>
            <p>{service.description}</p>
          </details>
        </div>

        {service.group === 'pipeline' ? (
          <button className="btn small" type="button" disabled={checking.length > 0} aria-label={`Check ${service.name} again`} onClick={() => check(service)}>
            {busy ? 'Checking…' : 'Check again'}
          </button>
        ) : target ? (
          <button className="btn small" type="button" aria-label={`Open ${CONSOLES[target].name} to look into it`} onClick={() => onSelect(target)}>
            Take a look
          </button>
        ) : null}
      </li>
    )
  }

  const usage = servicePanel.usage
  const meters = [
    { label: 'Processor', percent: usage.cpuPercent },
    { label: 'Memory', percent: memoryPercent(usage.memoryUsedBytes, usage.memoryTotalBytes) },
  ]

  return (
    <div className="vh">
      <nav className="vh-picks" aria-label="Health views">
        {tabs.map((tab) => (
          <button
            key={tab.value}
            type="button"
            className={`vh-pick vh-pick-${tab.tone}`}
            aria-pressed={tab.value === view}
            onClick={() => onSelect(tab.value)}
          >
            <span className="vh-pick-icon" aria-hidden="true">
              <PlainIcon name={TAB_ICONS[tab.value]} size={30} />
            </span>
            <span className="vh-pick-label">{tab.label}</span>
            <span className="vh-pick-note">{TONE_WORDS[tab.tone]}</span>
          </button>
        ))}
      </nav>

      <div className="visually-hidden" role="status">
        {message}
      </div>
      {message && <p className="vh-message">{message}</p>}

      {view === 'overview' && (
        <>
          <TempleView services={services} />

          <ul className="vhome-tiles vh-tiles" aria-label="Health in numbers">
            <li className="vtile vtile-good">
              <span className="vtile-value">
                {healthy.length}
                <span className="vtile-total"> / {services.length}</span>
              </span>
              <span className="vtile-label">services are healthy</span>
            </li>
            <li className="vtile vtile-look">
              <span className="vtile-value">{trouble.length}</span>
              <span className="vtile-label">{trouble.length === 1 ? 'needs a look' : 'need a look'}</span>
            </li>
            {canCheck && (
              <li className="vtile vtile-check">
                <span className="vtile-label">Want a fresh look at everything?</span>
                <button className="btn primary vtile-action-btn" type="button" disabled={checking.length > 0} onClick={() => check()}>
                  {checking.length > 0 ? 'Checking…' : 'Check everything'}
                </button>
              </li>
            )}
          </ul>

          {trouble.length === 0 ? (
            <p className="vh-calm">Everything AthenaSec relies on is healthy. Nothing needs you right now.</p>
          ) : (
            <section aria-labelledby="vhTrouble">
              <h2 id="vhTrouble">Needs a look</h2>
              <ul className="vh-cards">
                {trouble.map(renderCard)}
              </ul>
            </section>
          )}

          {healthy.length > 0 && (
            <section aria-labelledby="vhHealthy">
              <h2 id="vhHealthy">Doing well</h2>
              <ul className="vh-healthy">
                {healthy.map((service) => (
                  <li key={service.id}>
                    <PlainIcon name="check" size={16} /> {service.name}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}

      {view === 'health' && (
        <>
          {canCheck && (
            <div className="vh-actions">
              <button className="btn primary" type="button" disabled={checking.length > 0} onClick={() => check()}>
                {checking.length > 0 ? 'Checking…' : 'Check everything'}
              </button>
            </div>
          )}

          {!isLive && (
            <section className="vh-meters" aria-label="How busy this machine is">
              <h2>How busy is the machine?</h2>
              <ul>
                {meters.map((meter) => (
                  <li key={meter.label}>
                    <span>{meter.label}</span>
                    <span
                      className="vh-meter"
                      role="meter"
                      aria-label={`${meter.label} in use`}
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={Number(percentText(meter.percent))}
                    >
                      <span className={meter.percent >= 85 ? 'bad' : meter.percent >= 60 ? 'warn' : 'ok'} style={{ width: `${Math.min(100, Math.max(0, meter.percent))}%` }} />
                    </span>
                    <strong>{percentText(meter.percent)}%</strong>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {SERVICE_GROUPS.map((group) => {
            const members = services.filter((item) => item.group === group.key)

            return (
              <section key={group.key} aria-labelledby={`vhGroup-${group.key}`}>
                <h2 id={`vhGroup-${group.key}`}>{group.key === 'pipeline' ? 'Spotting and thinking' : 'Security tools'}</h2>
                <ul className="vh-cards">
                  {members.map(renderCard)}
                </ul>
              </section>
            )
          })}
        </>
      )}

      {view !== 'overview' && view !== 'health' && (
        <section className={`vh-console vh-${consoleStatus[view].tone === 'ok' ? 'ok' : consoleStatus[view].tone === 'danger' ? 'bad' : 'warn'}`} aria-labelledby="vhConsole">
          <span className="vh-card-icon" aria-hidden="true">
            <PlainIcon name={TAB_ICONS[view]} size={28} />
          </span>
          <h2 id="vhConsole">{CONSOLES[view].name}</h2>
          <p className="vh-word">{consoleStatus[view].word}</p>
          <p>
            {CONSOLES[view].name} has its own screen. It opens in a new tab, and your browser may ask you to confirm it the first time.
          </p>
          <a className="btn primary" href={CONSOLES[view].origin} target="_blank" rel="noopener noreferrer">
            Open {CONSOLES[view].name}
          </a>
        </section>
      )}
    </div>
  )
}

export default VisualHealth
