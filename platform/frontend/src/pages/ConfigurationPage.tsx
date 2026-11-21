import {
  useMemo,
  useState,
  type CSSProperties,
  type ChangeEvent,
  type FormEvent,
} from 'react'
import type {
  ConfigurationState,
  ConfigurationValues,
} from '../types/configurationTypes'

import {
  configurationLimits,
  destinationOptions,
  environmentOptions,
  initialConfiguration,
  modeOptions,
  notificationOptions,
} from '../data/configurationData'
import { useLiveData } from '../api/liveDataContext'
import { useAdminState } from '../hooks/useAdminState'
import { useViewMode } from '../hooks/useViewMode'
import { statusTone } from '../utils/statusTone'
import VisualConfigurationCard from '../components/VisualConfigurationCard'

// Everyday words for the choices (Visual mode)
const PLAIN_DESTINATION: Record<string, string> = {
  OpenSearch: 'A searchable store',
  'Local File': 'A file on the server',
  Syslog: 'The security log server',
}
const PLAIN_LOGGING_MODE: Record<string, string> = {
  Realtime: 'Straight away',
  Batch: 'In batches',
  Manual: 'Only when asked',
}
const PLAIN_NOTIFY: Record<string, string> = {
  'Email + In-App': 'Email and in the app',
  'Email Only': 'Email only',
  'In-App Only': 'In the app only',
  Disabled: 'Do not tell me',
}

const { correlationWindowMinutes: windowLimits, criticalRiskThreshold: criticalLimits, retentionDays } =
  configurationLimits

// A number field's value, or null when it is empty or not a number
function numberOf(value: string) {
  const parsed = Number(value)

  return value.trim() === '' || Number.isNaN(parsed) ? null : parsed
}

function ConfigurationPage() {
  const visual = useViewMode() === 'visual'

  // Live mode: the data comes from the backend
  const isLive = useLiveData().mode === 'live'

  // The saved values live in shared admin state; saving is audited
  const {
    configuration: savedConfiguration,
    saveConfiguration: storeConfiguration,
  } = useAdminState()

  const [configuration, setConfiguration] =
    useState<ConfigurationValues>(savedConfiguration)
  const [saving, setSaving] = useState(false)

  // Live mode: the backend's values arrive after the page opens; show them unless something is being edited
  const [shownSaved, setShownSaved] = useState(savedConfiguration)

  if (shownSaved !== savedConfiguration) {
    setShownSaved(savedConfiguration)

    if (JSON.stringify(configuration) === JSON.stringify(shownSaved)) {
      setConfiguration(savedConfiguration)
    }
  }

  const [configurationState, setConfigurationState] =
    useState<ConfigurationState>('Saved')

  const [validationError, setValidationError] = useState('')
  const [pageMessage, setPageMessage] = useState('')

  const hasUnsavedChanges = useMemo(() => {
    return (
      JSON.stringify(configuration) !==
      JSON.stringify(savedConfiguration)
    )
  }, [configuration, savedConfiguration])

  function setField(name: keyof ConfigurationValues, value: string) {
    setConfiguration((currentConfiguration) => ({
      ...currentConfiguration,
      [name]: value,
    }))

    setConfigurationState('Draft')
    setValidationError('')
    // The unsaved-changes banner already says so
    setPageMessage('')
  }

  function handleConfigurationChange(
    event:
      | ChangeEvent<HTMLInputElement>
      | ChangeEvent<HTMLSelectElement>,
  ) {
    setField(
      event.target.name as keyof ConfigurationValues,
      event.target.value,
    )
  }

  function validateConfiguration() {
    if (!configuration.organization.trim()) {
      return 'Organization is required.'
    }

    if (!configuration.workspace.trim()) {
      return 'Workspace is required.'
    }

    const correlationWindow = Number(
      configuration.correlationWindowMinutes,
    )

    if (
      Number.isNaN(correlationWindow) ||
      correlationWindow < windowLimits.min ||
      correlationWindow > windowLimits.max
    ) {
      return `Correlation window must be between ${windowLimits.min} and ${windowLimits.max} minutes.`
    }

    const criticalRiskThreshold = Number(
      configuration.criticalRiskThreshold,
    )

    if (
      Number.isNaN(criticalRiskThreshold) ||
      criticalRiskThreshold < criticalLimits.min ||
      criticalRiskThreshold > criticalLimits.max
    ) {
      return `Critical risk threshold must be between ${criticalLimits.min} and ${criticalLimits.max}.`
    }

    const hotStorageDays = Number(
      configuration.hotStorageDays,
    )

    if (
      Number.isNaN(hotStorageDays) ||
      hotStorageDays < retentionDays.min ||
      hotStorageDays > retentionDays.max
    ) {
      return `Hot storage retention must be between ${retentionDays.min} and ${retentionDays.max} days.`
    }

    const auditRetentionDays = Number(
      configuration.auditRetentionDays,
    )

    if (
      Number.isNaN(auditRetentionDays) ||
      auditRetentionDays < retentionDays.min ||
      auditRetentionDays > retentionDays.max
    ) {
      return `Audit retention must be between ${retentionDays.min} and ${retentionDays.max} days.`
    }

    if (auditRetentionDays < hotStorageDays) {
      return 'Audit retention cannot be shorter than hot storage retention.'
    }

    return ''
  }

  async function saveConfiguration(
    event: FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault()

    if (saving) {
      return
    }

    const error = validateConfiguration()

    if (error) {
      setValidationError(error)
      setConfigurationState('Error')
      setPageMessage('Configuration could not be saved.')
      return
    }

    setSaving(true)
    const refusal = await storeConfiguration(configuration)
    setSaving(false)

    if (refusal) {
      setConfigurationState('Error')
      setPageMessage(`Configuration could not be saved: ${refusal}`)
      return
    }

    setConfigurationState('Saved')
    setValidationError('')
    setPageMessage(
      'Configuration saved.',
    )
  }

  function cancelChanges() {
    setConfiguration(savedConfiguration)
    setConfigurationState('Saved')
    setValidationError('')
    setPageMessage('Unsaved changes were discarded.')
  }

  function restoreDefaults() {
    setConfiguration(initialConfiguration)
    setConfigurationState('Draft')
    setValidationError('')
    setPageMessage(
      'Default values restored. Save to keep these changes.',
    )
  }

  // Bars: the critical score out of 100, and hot storage inside audit retention
  const criticalValue = numberOf(configuration.criticalRiskThreshold)
  const hotDays = numberOf(configuration.hotStorageDays)
  const auditDays = numberOf(configuration.auditRetentionDays)
  const retentionValid =
    hotDays !== null && auditDays !== null && hotDays > 0 && auditDays >= hotDays

  if (visual) {
    const days = (value: string) => `${value || '?'} ${value === '1' ? 'day' : 'days'}`

    return (
      <section
        className="page active"
        data-page="configuration"
        data-page-name="Configuration"
        data-admin-only
        data-search-page
      >
        <div className="headline">
          <div>
            <h1>Detection settings</h1>
            <p className="sub">
              These settings decide what Athena treats as a threat, how long she remembers it and who she tells.
            </p>
          </div>

          <div className="headline-actions">
            <span className={`pill ${statusTone(configurationState)}`} id="configState">
              {configurationState === 'Saved' ? 'Saved' : configurationState === 'Draft' ? 'Not saved yet' : 'Needs a fix'}
            </span>
          </div>
        </div>

        <ul className="vhome-tiles vq-tiles" aria-label="Current detection settings">
          <li style={{ '--i': 0 } as CSSProperties}>
            <div className="vtile vq-tile-peach">
              <strong className="vtile-value">{configuration.criticalRiskThreshold || '?'}</strong>
              <span className="vtile-label">score out of 100 before a threat counts as critical</span>
            </div>
          </li>
          <li style={{ '--i': 1 } as CSSProperties}>
            <div className="vtile vq-tile-sky">
              <strong className="vtile-value">
                {configuration.correlationWindowMinutes || '?'}
                <span className="vtile-total">min</span>
              </strong>
              <span className="vtile-label">window for joining related events into one threat</span>
            </div>
          </li>
          <li style={{ '--i': 2 } as CSSProperties}>
            <div className="vtile vq-tile-mint">
              <strong className="vtile-value">{days(configuration.auditRetentionDays)}</strong>
              <span className="vtile-label">how long the history of changes is kept</span>
            </div>
          </li>
        </ul>

        {pageMessage && (
          <div className="notice" role="status">
            {pageMessage}
          </div>
        )}

        {validationError && (
          <div className="notice" role="alert">
            <strong>Something needs a fix</strong>
            <p className="sub" style={{ marginTop: '6px' }}>
              {validationError}
            </p>
          </div>
        )}

        <form onSubmit={saveConfiguration} noValidate className="vq-form">
          <section className="vq-section" aria-labelledby="vqThreat">
            <h2 id="vqThreat">What counts as a threat</h2>
            <div className="vq-grid">
              <VisualConfigurationCard
                tint="peach"
                question="How serious must a threat be before Athena treats it as critical?"
                big={<>{configuration.criticalRiskThreshold || '?'}<span className="vq-unit"> out of 100</span></>}
                note="Lower it and more threats are called critical. Raise it and only the worst ones are."
              >
                <label className="form-label" htmlFor="criticalRiskThreshold">Critical score</label>
                <input
                  className="field-input"
                  id="criticalRiskThreshold"
                  name="criticalRiskThreshold"
                  autoComplete="off"
                  type="number"
                  min={criticalLimits.min}
                  max={criticalLimits.max}
                  value={configuration.criticalRiskThreshold}
                  onChange={handleConfigurationChange}
                />
                <div
                  className="vq-bar"
                  role="img"
                  aria-label={
                    criticalValue === null
                      ? 'Critical score not set'
                      : `Critical score ${criticalValue} out of 100`
                  }
                >
                  <span style={{ width: `${Math.min(100, Math.max(0, criticalValue ?? 0))}%` }} />
                </div>
                <p className="vq-hint">Pick a number from {criticalLimits.min} to {criticalLimits.max}.</p>
              </VisualConfigurationCard>

              <VisualConfigurationCard
                tint="sky"
                question="How close together must events be to count as one threat?"
                big={<>{configuration.correlationWindowMinutes || '?'}<span className="vq-unit"> minutes</span></>}
                note="Events from the same place inside this time are joined into one alert instead of many."
              >
                <label className="form-label" htmlFor="correlationWindowMinutes">Minutes apart</label>
                <input
                  className="field-input"
                  id="correlationWindowMinutes"
                  name="correlationWindowMinutes"
                  autoComplete="off"
                  type="number"
                  min={windowLimits.min}
                  max={windowLimits.max}
                  value={configuration.correlationWindowMinutes}
                  onChange={handleConfigurationChange}
                />
                <p className="vq-hint">Pick from {windowLimits.min} to {windowLimits.max} minutes.</p>
              </VisualConfigurationCard>
            </div>
          </section>

          <section className="vq-section" aria-labelledby="vqTell">
            <h2 id="vqTell">Who Athena tells</h2>
            <div className="vq-grid">
              <VisualConfigurationCard
                tint="sun"
                question="How should Athena tell you about a critical threat?"
                big={PLAIN_NOTIFY[configuration.criticalAlertNotification] ?? configuration.criticalAlertNotification}
                note="This is only about critical threats. Pick the way you would like to hear."
              >
                <div className="vq-choices" role="group" aria-label="How to hear about critical threats">
                  {notificationOptions.map((option) => (
                    <button
                      key={option}
                      type="button"
                      className="vq-choice"
                      aria-pressed={configuration.criticalAlertNotification === option}
                      onClick={() => setField('criticalAlertNotification', option)}
                    >
                      {PLAIN_NOTIFY[option] ?? option}
                    </button>
                  ))}
                </div>
                <p className="vq-hint">
                  {isLive
                    ? 'Your choice is saved. Sending the messages is not connected yet.'
                    : 'In this demo nothing is really sent.'}
                </p>
              </VisualConfigurationCard>
            </div>
          </section>

          <section className="vq-section" aria-labelledby="vqKeep">
            <h2 id="vqKeep">What Athena remembers</h2>
            <div className="vq-grid">
              <VisualConfigurationCard
                tint="mint"
                question="How long should recent records stay quick to open?"
                big={days(configuration.hotStorageDays)}
                note="Recent records open instantly. After this time they are filed away."
              >
                <label className="form-label" htmlFor="hotStorageDays">Days of quick access</label>
                <input
                  className="field-input"
                  id="hotStorageDays"
                  name="hotStorageDays"
                  autoComplete="off"
                  type="number"
                  min={retentionDays.min}
                  max={retentionDays.max}
                  value={configuration.hotStorageDays}
                  onChange={handleConfigurationChange}
                />
                <p className="vq-hint">Pick from {retentionDays.min} to {retentionDays.max} days.</p>
              </VisualConfigurationCard>

              <VisualConfigurationCard
                tint="mint"
                question="How long should the history of changes be kept?"
                big={days(configuration.auditRetentionDays)}
                note="It must be at least as long as the quick access time above."
              >
                <label className="form-label" htmlFor="auditRetentionDays">Days of history</label>
                <input
                  className="field-input"
                  id="auditRetentionDays"
                  name="auditRetentionDays"
                  autoComplete="off"
                  type="number"
                  min={retentionDays.min}
                  max={retentionDays.max}
                  value={configuration.auditRetentionDays}
                  onChange={handleConfigurationChange}
                />
                {retentionValid && hotDays !== null && auditDays !== null ? (
                  <div
                    className="vq-bar vq-bar-split"
                    role="img"
                    aria-label={`Quick access ${hotDays} days, history ${auditDays} days`}
                  >
                    <span style={{ flexGrow: hotDays }} />
                    <span className="vq-bar-rest" style={{ flexGrow: auditDays - hotDays }} />
                  </div>
                ) : (
                  <p className="vq-hint">Enter both numbers of days to see them side by side.</p>
                )}
              </VisualConfigurationCard>

              <VisualConfigurationCard
                tint="lilac"
                question="Where should Athena keep her records?"
                big={PLAIN_DESTINATION[configuration.loggingDestination] ?? configuration.loggingDestination}
                note="This is the place security events and changes are sent."
              >
                <label className="form-label" htmlFor="loggingDestination">Keep records in</label>
                <select
                  className="select-input"
                  id="loggingDestination"
                  name="loggingDestination"
                  autoComplete="off"
                  value={configuration.loggingDestination}
                  onChange={handleConfigurationChange}
                >
                  {destinationOptions.map((option) => (
                    <option value={option} key={option}>
                      {PLAIN_DESTINATION[option] ?? option}
                    </option>
                  ))}
                </select>
              </VisualConfigurationCard>

              <VisualConfigurationCard
                tint="lilac"
                question="How quickly should records be sent there?"
                big={PLAIN_LOGGING_MODE[configuration.loggingMode] ?? configuration.loggingMode}
                note="Straight away is the freshest. Batches are tidier but a little behind."
              >
                <label className="form-label" htmlFor="loggingMode">Send records</label>
                <select
                  className="select-input"
                  id="loggingMode"
                  name="loggingMode"
                  autoComplete="off"
                  value={configuration.loggingMode}
                  onChange={handleConfigurationChange}
                >
                  {modeOptions.map((option) => (
                    <option value={option} key={option}>
                      {PLAIN_LOGGING_MODE[option] ?? option}
                    </option>
                  ))}
                </select>
              </VisualConfigurationCard>
            </div>
          </section>

          <section className="vq-section" aria-labelledby="vqWork">
            <h2 id="vqWork">Your workspace</h2>
            <div className="vq-grid">
              <VisualConfigurationCard
                tint="sky"
                question="What is your organization called?"
                big={configuration.organization || 'No name yet'}
                note="This name is shown across the workspace."
              >
                <label className="form-label" htmlFor="organization">Organization name</label>
                <input
                  className="field-input"
                  id="organization"
                  name="organization"
                  value={configuration.organization}
                  onChange={handleConfigurationChange}
                  autoComplete="off"
                />
              </VisualConfigurationCard>

              <VisualConfigurationCard
                tint="sky"
                question="Is this the live system or a practice one?"
                big={configuration.workspace}
                note="Production is the real thing. The others are for trying things out."
              >
                <label className="form-label" htmlFor="workspace">Environment</label>
                <select
                  className="select-input"
                  id="workspace"
                  name="workspace"
                  autoComplete="off"
                  value={configuration.workspace}
                  onChange={handleConfigurationChange}
                >
                  {environmentOptions.map((option) => (
                    <option value={option} key={option}>
                      {option}
                    </option>
                  ))}
                </select>
              </VisualConfigurationCard>
            </div>
          </section>

          <div className="vq-save" id="configUnsaved">
            <p className="vq-save-text">
              {hasUnsavedChanges ? 'You have changes that are not saved yet. ' : ''}
              Every change you save is written to the audit history, so there is always a record of who changed what.
            </p>
            <div className="vq-save-actions">
              <button className="btn primary" type="submit" disabled={saving || !hasUnsavedChanges}>
                {saving ? 'Saving…' : 'Save changes'}
              </button>
              <button className="btn" type="button" onClick={cancelChanges} disabled={!hasUnsavedChanges}>
                Discard
              </button>
              <button className="btn danger" type="button" onClick={restoreDefaults}>
                Back to defaults
              </button>
            </div>
          </div>
        </form>

        <details className="vq-details">
          <summary>More details</summary>
          <p>
            Technical names: correlation window (events grouped by source), critical risk threshold (score from
            {' '}{criticalLimits.min} to {criticalLimits.max}), hot storage and audit retention (days), logging
            destination and logging mode. The audit retention cannot be shorter than hot storage.
          </p>
        </details>
      </section>
    )
  }

  return (
    <section
      className="page active"
      data-page="configuration"
      data-page-name="Configuration"
      data-admin-only
      data-search-page
    >
      <div className="headline">
        <div>
          <h1>Configuration</h1>

          <p className="sub">
            How AthenaSec detects, stores and notifies across the workspace.
          </p>
        </div>

        <div className="headline-actions">
          <span
            className={`pill ${statusTone(configurationState)}`}
            id="configState"
          >
            {configurationState}
          </span>

          <button
            className="btn danger"
            type="button"
            onClick={restoreDefaults}
          >
            Restore Defaults
          </button>
        </div>
      </div>

      {pageMessage && (
        <div className="notice" role="status">
          {pageMessage}
        </div>
      )}

      {validationError && (
        <div className="notice" role="alert">
          <strong>Configuration error</strong>

          <p className="sub" style={{ marginTop: '6px' }}>
            {validationError}
          </p>
        </div>
      )}

      <form onSubmit={saveConfiguration} className="cfg-form" noValidate>
        {hasUnsavedChanges && (
          <div className="cfg-unsaved" role="status" id="configUnsaved">
            <span className="cfg-unsaved-dot" aria-hidden="true" />

            <span className="cfg-unsaved-text">
              You have unsaved changes. Saving is recorded in the audit log.
            </span>

            <button className="btn" type="button" onClick={cancelChanges}>
              Discard
            </button>

            <button className="btn primary" type="submit" disabled={saving}>
              {saving ? 'Saving…' : 'Save configuration'}
            </button>
          </div>
        )}

        <div className="cfg-grid">
          <section className="card cfg-card" aria-labelledby="cfgWorkspaceTitle">
            <h2 id="cfgWorkspaceTitle">Workspace</h2>

            <div className="cfg-field">
              <label className="form-label" htmlFor="organization">
                Organization name
              </label>

              <input
                className="field-input"
                id="organization"
                name="organization"
                value={configuration.organization}
                onChange={handleConfigurationChange}
                autoComplete="off"
                placeholder="AthenaSec SOC…"
              />
            </div>

            <div className="cfg-field">
              <label className="form-label" htmlFor="workspace">
                Environment
              </label>

              <select
                className="select-input"
                id="workspace"
                name="workspace"
                autoComplete="off"
                value={configuration.workspace}
                onChange={handleConfigurationChange}
              >
                {environmentOptions.map((option) => (
                  <option value={option} key={option}>
                    {option}
                  </option>
                ))}
              </select>
            </div>
          </section>

          <section className="card cfg-card" aria-labelledby="cfgDetectionTitle">
            <h2 id="cfgDetectionTitle">Detection</h2>

            <div className="cfg-field">
              <label className="form-label" htmlFor="correlationWindowMinutes">
                Correlation window
              </label>

              <div className="cfg-number">
                <input
                  className="field-input"
                  id="correlationWindowMinutes"
                  name="correlationWindowMinutes"
                  autoComplete="off"
                  type="number"
                  min={windowLimits.min}
                  max={windowLimits.max}
                  value={configuration.correlationWindowMinutes}
                  onChange={handleConfigurationChange}
                />

                <span className="unit">minutes</span>
              </div>

              <p className="sub cfg-hint">
                Allowed: {windowLimits.min} to {windowLimits.max}. Events from
                the same source inside this window are grouped into one alert.
              </p>
            </div>

            <div className="cfg-field">
              <label className="form-label" htmlFor="criticalRiskThreshold">
                Critical risk threshold
              </label>

              <div className="cfg-number">
                <input
                  className="field-input"
                  id="criticalRiskThreshold"
                  name="criticalRiskThreshold"
                  autoComplete="off"
                  type="number"
                  min={criticalLimits.min}
                  max={criticalLimits.max}
                  value={configuration.criticalRiskThreshold}
                  onChange={handleConfigurationChange}
                />

                <span className="unit">/ 100</span>
              </div>

              <div
                className="cfg-bar cfg-threshold"
                role="img"
                aria-label={
                  criticalValue === null
                    ? 'Critical risk threshold not set'
                    : `Critical risk threshold ${criticalValue} out of 100`
                }
              >
                <span
                  className="cfg-threshold-fill"
                  style={{
                    width: `${Math.min(100, Math.max(0, criticalValue ?? 0))}%`,
                  }}
                />
              </div>

              <p className="sub cfg-hint">
                Allowed: {criticalLimits.min} to {criticalLimits.max}. Alerts at
                or above this score are treated as critical.
              </p>
            </div>
          </section>

          <section className="card cfg-card" aria-labelledby="cfgLoggingTitle">
            <h2 id="cfgLoggingTitle">Logging and retention</h2>

            <div className="cfg-pair">
              <div className="cfg-field">
                <label className="form-label" htmlFor="loggingDestination">
                  Destination
                </label>

                <select
                  className="select-input"
                  id="loggingDestination"
                  name="loggingDestination"
                  autoComplete="off"
                  value={configuration.loggingDestination}
                  onChange={handleConfigurationChange}
                >
                  {destinationOptions.map((option) => (
                    <option value={option} key={option}>
                      {option}
                    </option>
                  ))}
                </select>
              </div>

              <div className="cfg-field">
                <label className="form-label" htmlFor="loggingMode">
                  Mode
                </label>

                <select
                  className="select-input"
                  id="loggingMode"
                  name="loggingMode"
                  autoComplete="off"
                  value={configuration.loggingMode}
                  onChange={handleConfigurationChange}
                >
                  {modeOptions.map((option) => (
                    <option value={option} key={option}>
                      {option}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <p className="sub cfg-hint">
              This controls how AthenaSec sends audit and security events to
              the configured destination.
            </p>

            <div className="cfg-pair">
              <div className="cfg-field">
                <label className="form-label" htmlFor="hotStorageDays">
                  Hot storage
                </label>

                <div className="cfg-number">
                  <input
                    className="field-input"
                    id="hotStorageDays"
                    name="hotStorageDays"
                    autoComplete="off"
                    type="number"
                    min={retentionDays.min}
                    max={retentionDays.max}
                    value={configuration.hotStorageDays}
                    onChange={handleConfigurationChange}
                  />

                  <span className="unit">days</span>
                </div>
              </div>

              <div className="cfg-field">
                <label className="form-label" htmlFor="auditRetentionDays">
                  Audit retention
                </label>

                <div className="cfg-number">
                  <input
                    className="field-input"
                    id="auditRetentionDays"
                    name="auditRetentionDays"
                    autoComplete="off"
                    type="number"
                    min={retentionDays.min}
                    max={retentionDays.max}
                    value={configuration.auditRetentionDays}
                    onChange={handleConfigurationChange}
                  />

                  <span className="unit">days</span>
                </div>
              </div>
            </div>

            {retentionValid && hotDays !== null && auditDays !== null ? (
              <div
                className="cfg-bar cfg-retention"
                role="img"
                aria-label={`Hot storage ${hotDays} days, audit retention ${auditDays} days`}
              >
                <span className="cfg-retention-hot" style={{ flexGrow: hotDays }}>
                  Hot, {hotDays} days
                </span>

                {auditDays > hotDays && (
                  <span
                    className="cfg-retention-audit"
                    style={{ flexGrow: auditDays - hotDays }}
                  >
                    Audit retention, {auditDays} days
                  </span>
                )}
              </div>
            ) : (
              <p className="sub cfg-hint" data-field="retention-bar-off">
                Enter hot storage and audit retention days to see them side by side.
              </p>
            )}

            <p className="sub cfg-hint">
              Allowed: {retentionDays.min} to {retentionDays.max} days. Audit
              retention must be equal to or longer than hot-storage retention.
            </p>
          </section>

          <section className="card cfg-card" aria-labelledby="cfgNotifyTitle">
            <h2 id="cfgNotifyTitle">Critical alert notifications</h2>

            <div
              className="cfg-choices"
              role="group"
              aria-label="Critical alert notifications"
            >
              {notificationOptions.map((option) => (
                <button
                  key={option}
                  type="button"
                  className="cfg-choice"
                  aria-pressed={configuration.criticalAlertNotification === option}
                  onClick={() => setField('criticalAlertNotification', option)}
                >
                  {option}
                </button>
              ))}
            </div>

            <div className="notice">
              {isLive
                ? 'The choice is saved. Sending email and in-app notifications is not connected yet.'
                : 'Notifications are simulated in this demo. No email or external message is sent.'}
            </div>
          </section>
        </div>
      </form>
    </section>
  )
}

export default ConfigurationPage
