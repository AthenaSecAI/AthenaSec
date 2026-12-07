import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'

import { useLiveData } from '../api/liveDataContext'
import AttackPathMap from '../components/AttackPathMap'
import RiskRing from '../components/RiskRing'
import Segmented from '../components/Segmented'
import SeverityBadge from '../components/SeverityBadge'
import {
  buildDecisionQueue,
  buildPosture,
  latestEventTime,
  mostUrgentPath,
} from '../data/analystDashboardData'
import { buildAttackMap } from '../data/attackPathData'
import { executionFor, needsDecision } from '../data/statusSummary'
import { PHONE_QUERY, useMediaQuery } from '../hooks/useMediaQuery'
import { useSocState } from '../hooks/useSocState'
import type { SearchNavigationState } from '../types/searchTypes'
import { statusTone } from '../utils/statusTone'

type MapView = 'map' | 'list'

const alertsLinkStateFor = (alertId: string): SearchNavigationState => ({ highlight: alertId })

// Live mode can have hundreds of alerts; the dashboard shows the most urgent few
const QUEUE_SHOWN = 5

const MAP_VIEWS = [
  { value: 'map' as const, label: 'Map' },
  { value: 'list' as const, label: 'List' },
]

function AnalystDashboardPage() {
  const {
    alerts,
    executions,
    cases,
    currentUser,
    approvals,
    toggleAlertStatus,
    assignToMe,
  } = useSocState()

  const live = useLiveData()

  const isPhone = useMediaQuery(PHONE_QUERY)
  const [view, setView] = useState<MapView>('map')
  // Phones always get the list; the map needs the room.
  const showMap = view === 'map' && !isPhone

  const attackMap = useMemo(
    () => buildAttackMap(alerts, executions, approvals),
    [alerts, executions, approvals],
  )
  const queue = useMemo(
    () => buildDecisionQueue(alerts, executions, approvals),
    [alerts, executions, approvals],
  )
  const posture = useMemo(
    () => buildPosture(alerts, executions, cases, approvals),
    [alerts, executions, cases, approvals],
  )

  // Start on the path that most needs attention: an active one waiting for approval, then by risk
  const [selectedId, setSelectedId] = useState(() => mostUrgentPath(attackMap.paths, queue))

  const dashboardSources = [live.alerts, live.cases, live.responses]
  if (dashboardSources.some((source) => source.items === null)) {
    return (
      <section className="page active">
        <h1>Security Dashboard</h1>
        <p role="status">{dashboardSources.some((source) => source.error) ? 'Dashboard data is unavailable.' : 'Loading dashboard…'}</p>
      </section>
    )
  }

  /*
    The attack-path map is drawn from the brute-force and privilege-misuse
    alerts (attackPathData.ts). When there are none, the dashboard lists the
    latest alerts instead of drawing a map.
  */
  if (attackMap.paths.length === 0) {
    const latest = [...alerts].sort((a, b) => b.risk - a.risk).slice(0, 8)

    return (
      <section className="page active" data-page="dashboard" data-page-name="Security Dashboard">
        <div className="headline">
          <div>
            <h1>Security Dashboard</h1>
            <p className="sub">
              {alerts.length === 0
                ? 'No alerts yet. New Wazuh alerts appear here once the agent has assessed them.'
                : `${alerts.length} ${alerts.length === 1 ? 'incident' : 'incidents'} shown, highest risk first.`}
            </p>
          </div>
          <p className="dash-latest">
            Latest event <span className="mono">{latestEventTime(alerts)}</span>
          </p>
        </div>

        <section className="card queue" aria-label="Latest alerts">
          {latest.length === 0 ? (
            <div className="empty">
              <p>Nothing to review right now.</p>
            </div>
          ) : (
            <ul className="queue-list">
              {latest.map((alert) => (
                <li key={alert.id}>
                  <Link className="queue-item" to="/app/alerts" state={alertsLinkStateFor(alert.id)}>
                    <RiskRing score={alert.risk} />
                    <span className="queue-text">
                      <span className="queue-title">
                        <span className="queue-name">{alert.attackType}</span>
                        <SeverityBadge severity={alert.severity} />
                      </span>
                      <span className="queue-meta">
                        <span className="mono">{alert.id}</span> at{' '}
                        <span className="mono">{alert.time}</span> on {alert.endpoint}
                      </span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
      </section>
    )
  }

  const selectedPath = attackMap.paths.find((path) => path.alert.id === selectedId) ?? attackMap.paths[0]
  const selected = selectedPath.alert
  const selectedDecision = queue.find((item) => item.alert.id === selected.id)
  const selectedEvidence = selected.summary
  const activePaths = attackMap.paths.filter((path) => path.status === 'active').length

  const alertsLinkState = (alertId: string): SearchNavigationState => ({ highlight: alertId })

  function decisionButtons(alertId: string, assignedAnalyst: string, where: string) {
    return (
      <>
        <button
          className="btn"
          type="button"
          aria-label={`Close alert ${alertId}${where}`}
          onClick={() => toggleAlertStatus(alertId)}
        >
          Close alert
        </button>
        {assignedAnalyst === currentUser ? (
          <span className="assigned-note">Assigned to you</span>
        ) : (
          <button
            className="btn ghost"
            type="button"
            aria-label={`Assign to me: ${alertId}${where}`}
            onClick={() => assignToMe(alertId)}
          >
            Assign to me
          </button>
        )}
      </>
    )
  }

  return (
    <section className="page active" data-page="dashboard" data-page-name="Security Dashboard">
      <div className="headline">
        <div>
          <h1>Security Dashboard</h1>
          <p className="sub">
            {activePaths === 0
              ? 'No attack path is active. Everything is blocked, contained or closed.'
              : `${activePaths} attack ${activePaths === 1 ? 'path is' : 'paths are'} still active. Everything else is blocked, contained or closed.`}
          </p>
        </div>
        <p className="dash-latest">
          Latest event <span className="mono">{latestEventTime(alerts)}</span>
        </p>
      </div>

      {/*
        The summary figures come first, so the overall picture is visible before
        any detail. Each bar shows the figure as a share of the incidents shown.
      */}
      <ul className="card posture dash-posture" aria-label="Current posture">
        {posture.map((item) => {
          const share = alerts.length === 0 ? 0 : Math.min(100, Math.round((item.value / alerts.length) * 100))
          return (
            <li key={item.label} className={item.tone ? `posture-${item.tone}` : undefined}>
              <strong>{item.value}</strong>
              <span className="posture-label">{item.label}</span>
              <span className="posture-meter" aria-hidden="true">
                <span style={{ width: `${share}%` }} />
              </span>
              <span className="posture-note">{item.note}</span>
            </li>
          )
        })}
      </ul>

      <div className="card key dash-hero">
        <section className="dash-map" aria-labelledby="mapTitle">
          <div className="dash-map-head">
            <h2 id="mapTitle">Attack paths today</h2>
            {!isPhone && (
              <Segmented label="Show attack paths as" options={MAP_VIEWS} value={view} onChange={setView} />
            )}
          </div>

          <p className="visually-hidden" id="pathSummary">
            {attackMap.summary}
          </p>

          {showMap ? (
            <AttackPathMap
              map={attackMap}
              selectedId={selected.id}
              onSelect={setSelectedId}
              describedBy="pathSummary"
            />
          ) : (
            <ul className="path-list" aria-label="Attack paths" aria-describedby="pathSummary">
              {attackMap.paths.map((path) => (
                <li key={path.alert.id}>
                  <button
                    type="button"
                    className={`path-list-item ${path.status}`}
                    aria-pressed={path.alert.id === selected.id}
                    onClick={() => setSelectedId(path.alert.id)}
                    data-path-id={path.alert.id}
                  >
                    <span className="path-list-top">
                      <span className="mono">{path.alert.id}</span>
                      <SeverityBadge severity={path.alert.severity} />
                      <span className={`path-status ${statusTone(path.statusLabel)}`}>{path.statusLabel}</span>
                    </span>
                    <span className="path-list-title">{path.alert.attackType}</span>
                    <span className="path-list-route mono">{path.route}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="dash-path" aria-labelledby="pathTitle" data-selected-path={selected.id}>
          <p className="visually-hidden" role="status">
            Showing {selected.id}, {selected.attackType}, {selectedPath.statusLabel}
          </p>

          <div className="dash-path-meta">
            <SeverityBadge severity={selected.severity} />
            <span className="mono">{selected.id}</span>
            <span className={`path-status ${statusTone(selectedPath.statusLabel)}`}>{selectedPath.statusLabel}</span>
          </div>

          <h2 className="dash-path-title" id="pathTitle">{selected.attackType}</h2>
          <p className="dash-path-route mono">{selectedPath.route}</p>

          <div className="dash-risk">
            <RiskRing score={selected.risk} size={54} />
            <div>
              <p className="dash-risk-score">
                {selected.risk}
                <span> / 100 risk</span>
              </p>
              <p className="dash-risk-evidence">{selectedEvidence}</p>
            </div>
          </div>

          <dl className="dash-path-facts">
            <div>
              <dt>Assigned</dt>
              <dd className="dash-assigned">{selected.assignedAnalyst}</dd>
            </div>
            <div>
              <dt>Status</dt>
              <dd>{selected.status}</dd>
            </div>
            <div>
              <dt>Response</dt>
              <dd className="mono">{executionFor(selected, executions)?.id ?? 'None'}</dd>
            </div>
          </dl>

          <div className="dash-path-actions">
            {needsDecision(selected, executions) && selectedDecision ? (
              decisionButtons(selected.id, selected.assignedAnalyst, '')
            ) : (
              <button className="btn" type="button" onClick={() => toggleAlertStatus(selected.id)}>
                {selected.status === 'Closed' ? 'Reopen alert' : 'Close alert'}
              </button>
            )}
            <Link className="btn ghost" to="/app/alerts" state={alertsLinkState(selected.id)}>
              Open in Alerts
            </Link>
          </div>
        </section>
      </div>

      <div className="dash-lower dash-lower-single">
        <section className="card dash-queue" aria-labelledby="queueTitle">
          <div className="dash-card-head">
            <h2 id="queueTitle">Needs a decision</h2>
            <Link className="text-link" to="/app/alerts">Open Alerts</Link>
          </div>

          {queue.length === 0 ? (
            <p className="dash-empty">Nothing needs a decision right now.</p>
          ) : (
            <ul className="decision-list">
              {queue.slice(0, QUEUE_SHOWN).map((item) => (
                <li key={item.alert.id} className="decision-item" data-decision-id={item.alert.id}>
                  <RiskRing score={item.alert.risk} size={38} />
                  <div className="decision-text">
                    <p className="decision-title">
                      <span>{item.alert.attackType} on {item.alert.endpoint}</span>
                      <SeverityBadge severity={item.alert.severity} />
                    </p>
                    <p className="decision-detail">
                      <span className="mono">{item.alert.id}</span> {item.detail}
                    </p>
                    <p className="decision-detail">
                      {item.alert.assignedAnalyst === 'Unassigned' ? (
                        'Not assigned yet'
                      ) : (
                        <>
                          Assigned to <span className="decision-assigned">{item.alert.assignedAnalyst}</span>
                        </>
                      )}
                    </p>
                  </div>
                  <div className="decision-actions">
                    {decisionButtons(item.alert.id, item.alert.assignedAnalyst, ' (from the queue)')}
                  </div>
                </li>
              ))}
            </ul>
          )}

          {queue.length > QUEUE_SHOWN && (
            <p className="dash-empty">
              Showing the {QUEUE_SHOWN} most urgent of {queue.length}.{' '}
              <Link className="text-link" to="/app/alerts">
                See all in Alerts
              </Link>
            </p>
          )}
        </section>
      </div>
    </section>
  )
}

export default AnalystDashboardPage