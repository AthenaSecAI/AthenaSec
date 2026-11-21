import { useState, type CSSProperties, type FormEvent } from 'react'
import { Link } from 'react-router-dom'

import { APPROVER_LABELS } from '../data/agentPolicyData'
import { alertEvidence } from '../data/alertDetailsData'
import { PLAIN_SEVERITY } from '../data/plainLanguageData'
import { clockOf, windowState } from '../data/policyEngine'
import { plainAsk, plainBecause, plainState } from '../data/visualApprovalsData'
import { useAssessments } from '../hooks/useAssessments'
import { useResponseState } from '../hooks/useResponseState'
import { useSocState } from '../hooks/useSocState'
import type { ApprovalRecord } from '../types/approvalTypes'
import type { DecisionRequest } from '../types/responseStateTypes'
import type { SearchNavigationState } from '../types/searchTypes'
import { statusTone } from '../utils/statusTone'

import ApprovalDetails from './ApprovalDetails'
import ApprovalStepper, { type ApprovalStage } from './ApprovalStepper'
import AttackGlyph from './AttackGlyph'
import RequestAgain from './RequestAgain'
import RiskAssessment from './RiskAssessment'

type VisualApprovalsProps = {
  waiting: ApprovalRecord[]
  decided: ApprovalRecord[]
  selectedId: string | null
  canDecide: (approval: ApprovalRecord) => boolean
  stateWord: (approval: ApprovalRecord) => string
  stageOf: (approval: ApprovalRecord) => ApprovalStage
  onDecided: (approval: ApprovalRecord) => void
}

type Choice = 'approve' | 'modify' | 'reject'

const linkState = (id: string): SearchNavigationState => ({ highlight: id })

const minutesOf = (approval: ApprovalRecord) => Number(approval.recommendation.action.params.duration_min)

type AnswerProps = {
  approval: ApprovalRecord
  onDecided: (approval: ApprovalRecord) => void
}

// Two big buttons; either one opens the reason (and, for less time, the minutes) before it is sent
function Answer({ approval, onDecided }: AnswerProps) {
  const { refusalFor, decide } = useResponseState()
  const refusal = refusalFor(approval)
  const recommended = minutesOf(approval)
  const [choice, setChoice] = useState<Choice | null>(null)
  const [reason, setReason] = useState('')
  const [minutes, setMinutes] = useState(String(Math.max(1, recommended - 1)))
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)

  function pick(next: Choice) {
    setChoice(next)
    setMessage('')
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()

    if (!choice) {
      return
    }

    setBusy(true)

    const request: DecisionRequest = {
      approvalId: approval.id,
      kind: choice,
      reason,
      minutes: choice === 'modify' ? Number(minutes) : undefined,
    }
    const outcome = await decide(request)

    setBusy(false)

    if (outcome.ok) {
      setMessage('')
      onDecided(approval)
      return
    }

    setMessage(outcome.reason)
  }

  const disabled = Boolean(refusal) || busy

  return (
    <form className="vappr-answer" data-field="decisionForm" onSubmit={submit} noValidate>
      <div className="vappr-buttons">
        <button
          type="button"
          className="vappr-btn vappr-yes"
          aria-pressed={choice === 'approve' || choice === 'modify'}
          disabled={disabled}
          onClick={() => pick('approve')}
        >
          Yes, go ahead
        </button>
        <button
          type="button"
          className="vappr-btn vappr-no"
          aria-pressed={choice === 'reject'}
          disabled={disabled}
          onClick={() => pick('reject')}
        >
          No, turn it down
        </button>
      </div>

      {choice && (
        <fieldset className="vappr-confirm" disabled={disabled}>
          <legend className="visually-hidden">Your decision</legend>

          {choice !== 'reject' && (
            <label className="vappr-less">
              <input
                type="checkbox"
                checked={choice === 'modify'}
                onChange={(event) => pick(event.target.checked ? 'modify' : 'approve')}
              />
              <span>Allow it for less time</span>
            </label>
          )}

          {choice === 'modify' && (
            <div className="vappr-field">
              <label className="form-label" htmlFor={`vminutes-${approval.id}`}>
                How many minutes
              </label>
              <input
                className="field-input"
                id={`vminutes-${approval.id}`}
                name="minutes"
                autoComplete="off"
                type="number"
                inputMode="numeric"
                min={1}
                max={Math.max(1, recommended - 1)}
                step={1}
                value={minutes}
                onChange={(event) => setMinutes(event.target.value)}
                aria-describedby={`vminutes-hint-${approval.id}`}
              />
              <p className="vappr-hint" id={`vminutes-hint-${approval.id}`}>
                Athena suggested {recommended} {recommended === 1 ? 'minute' : 'minutes'}. You can shorten it, never
                make it longer.
              </p>
            </div>
          )}

          <div className="vappr-field">
            <label className="form-label" htmlFor={`vreason-${approval.id}`}>
              {choice === 'reject' ? 'Why are you turning it down? (required)' : 'Why is it okay? (required)'}
            </label>
            <textarea
              className="textarea-input"
              id={`vreason-${approval.id}`}
              name="reason"
              autoComplete="off"
              rows={2}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            />
          </div>

          <button className={`vappr-send ${choice === 'reject' ? 'reject' : ''}`} type="submit">
            {choice === 'reject' ? 'Confirm: turn it down' : choice === 'modify' ? 'Confirm: go ahead for less time' : 'Confirm: go ahead'}
          </button>
        </fieldset>
      )}

      {refusal && (
        <p className="notice approval-refusal" data-field="refusal">
          {refusal}
        </p>
      )}

      <p className="approval-message" role="status" data-field="decisionMessage">
        {message}
      </p>
    </form>
  )
}

type DetailsProps = {
  approval: ApprovalRecord
  open: boolean
  stage: ApprovalStage
}

// Everything technical Visual mode keeps out of sight: ids, tokens, rule names, steps, evidence, risk breakdown
function MoreDetails({ approval, open, stage }: DetailsProps) {
  const { tokens, facts, runs, refusals, actor } = useResponseState()
  const { alerts } = useSocState()
  const assessments = useAssessments()
  const alert = alerts.find((item) => item.id === approval.recommendation.alertId)
  const run = runs.find((item) => item.approvalId === approval.id)
  const alertId = approval.recommendation.alertId
  const isLead = actor?.role === 'soc_lead'

  return (
    <details className="vappr-more" open={open || undefined}>
      <summary>More details</summary>
      <div className="vappr-more-body">
        {approval.decision === 'Approved' && (
          <section aria-label="Execution">
            <h4 className="workspace-subhead">Execution</h4>
            <ApprovalStepper stage={stage} />
            {refusals[approval.id] && (
              <p className="notice approval-refusal" data-field="executionRefusal">
                The action did not run: {refusals[approval.id]}
              </p>
            )}
          </section>
        )}

        <h4 className="workspace-subhead">Request</h4>
        <ApprovalDetails
          approval={approval}
          token={tokens.find((token) => token.id === approval.tokenId)}
          facts={facts.find((item) => item.approvalId === approval.id)}
          failed={run?.result === 'Failed'}
        />

        {run && (run.result === 'Failed' || run.reversedAt) && (
          <RequestAgain run={run} alertOpen={alert?.status === 'Open'} />
        )}

        <section aria-label="Why it was recommended" data-field="why">
          <h4 className="workspace-subhead">Key evidence</h4>
          <ul className="evidence-list" data-field="keyEvidence">
            {(alertEvidence[alertId] ?? []).map((item) => (
              <li key={item.text}>
                <span className={`evidence-tag ${item.source.toLowerCase()}`}>{item.source}</span>
                <span>{item.text}</span>
              </li>
            ))}
          </ul>
          {assessments[alertId] && <RiskAssessment assessment={assessments[alertId]} />}
        </section>

        {!isLead && (
          <div className="vappr-links">
            <Link className="btn ghost" to="/app/alerts" state={linkState(alertId)}>
              Open {alertId}
            </Link>
            {run && (
              <Link className="btn ghost" to="/app/incident" state={linkState(run.id)}>
                View {run.id}
              </Link>
            )}
          </div>
        )}
      </div>
    </details>
  )
}

const TILE_ICONS = {
  wait: 'M11 17V8.5a2 2 0 0 1 4 0V15m0-7.5V6.5a2 2 0 0 1 4 0V15m0-6a2 2 0 0 1 4 0v8.5c0 5-3 9-8 9-4 0-6-2-8-5l-3-5a2 2 0 0 1 3.4-2L11 17',
  others: 'M16 6a4 4 0 1 1 0 8 4 4 0 0 1 0-8zM8 26c0-5 3.5-8 8-8s8 3 8 8',
  done: 'M16 4l10 4v7c0 7-4.5 11.5-10 13-5.5-1.5-10-6-10-13V8zM11 16l3.5 3.5L21.5 12',
} as const

/*
  Visual mode's Approvals body: three answer tiles, one big friendly card per
  request that needs a decision, then a calm list of what was decided. The
  buttons call the same decide() as Technical mode, reason rule included.
*/
function VisualApprovals({
  waiting,
  decided,
  selectedId,
  canDecide,
  stateWord,
  stageOf,
  onDecided,
}: VisualApprovalsProps) {
  const { now } = useResponseState()
  const { alerts } = useSocState()
  const alertFor = (approval: ApprovalRecord) => alerts.find((alert) => alert.id === approval.recommendation.alertId)

  const forYou = waiting.filter(canDecide).length

  const tiles = [
    { key: 'wait', value: forYou, label: forYou === 1 ? 'request is waiting for you' : 'requests are waiting for you' },
    {
      key: 'others',
      value: waiting.length - forYou,
      label: waiting.length - forYou === 1 ? 'request is for someone else' : 'requests are for someone else',
    },
    { key: 'done', value: decided.length, label: decided.length === 1 ? 'request already decided' : 'requests already decided' },
  ] as const

  return (
    <>
      <ul className="vhome-tiles" aria-label="Requests at a glance">
        {tiles.map((tile, index) => (
          <li key={tile.key} style={{ '--i': index } as CSSProperties}>
            <div className={`vtile vappr-tile vappr-tile-${tile.key}`}>
              <span className="vtile-icon" aria-hidden="true">
                <svg viewBox="0 0 32 32" width="30" height="30" focusable="false">
                  <path d={TILE_ICONS[tile.key]} />
                </svg>
              </span>
              <span className="vtile-value">{tile.value}</span>
              <span className="vtile-label">{tile.label}</span>
            </div>
          </li>
        ))}
      </ul>

      <section className="vappr-section" aria-labelledby="vapprWaiting">
        <h2 id="vapprWaiting">Needs a decision</h2>

        {waiting.length === 0 ? (
          <p className="vappr-empty">Nothing is waiting. Athena will not do anything until you say yes.</p>
        ) : (
          <ul className="vappr-list">
            {waiting.map((approval) => {
              const alert = alertFor(approval)
              const left = windowState(approval.recommendation.approvalDeadline, now)
              const because = plainBecause(alert)

              return (
                <li key={approval.id}>
                  <article
                    className="vappr-card"
                    data-record-id={approval.id}
                    data-selected={approval.id === selectedId || undefined}
                    tabIndex={-1}
                  >
                    <div className="vappr-top">
                      {alert && <AttackGlyph group={alert.attackGroup} />}
                      <div className="vappr-chips">
                        {alert && (
                          <span className={`plain-sev ${statusTone(alert.severity)}`}>
                            {PLAIN_SEVERITY[alert.severity]}
                          </span>
                        )}
                        <span className={`vappr-time ${left.open ? '' : 'over'}`}>
                          {left.open ? `Can wait: ${left.label}` : 'Time to decide has passed'}
                        </span>
                      </div>
                    </div>

                    <h3 className="vappr-ask">
                      {plainAsk(approval)}
                      {because && <span className="vappr-because"> {because}.</span>}
                    </h3>
                    <p className="vappr-note">
                      Nothing happens until you answer.
                      {canDecide(approval) ? '' : ` This one needs a ${APPROVER_LABELS[approval.requiredRole]}.`}
                    </p>

                    <Answer approval={approval} onDecided={onDecided} />
                    <MoreDetails approval={approval} open={approval.id === selectedId} stage={stageOf(approval)} />
                  </article>
                </li>
              )
            })}
          </ul>
        )}
      </section>

      <section className="vappr-section" aria-labelledby="vapprDecided">
        <h2 id="vapprDecided">Already decided</h2>

        {decided.length === 0 ? (
          <p className="vappr-empty">Nothing has been decided yet.</p>
        ) : (
          <ul className="vappr-list calm">
            {decided.map((approval) => {
              const alert = alertFor(approval)
              const word = stateWord(approval)
              const because = plainBecause(alert)

              return (
                <li key={approval.id}>
                  <article
                    className="vappr-card calm"
                    data-record-id={approval.id}
                    data-selected={approval.id === selectedId || undefined}
                    tabIndex={-1}
                  >
                    <div className="vappr-top">
                      {alert && <AttackGlyph group={alert.attackGroup} />}
                      <div className="vappr-chips">
                        <span className={`plain-sev ${statusTone(word)}`}>{plainState(word)}</span>
                        <span className="vappr-time">
                          Decided at {clockOf(approval.decidedAt ?? approval.recommendation.createdAt)}
                        </span>
                      </div>
                    </div>
                    <p className="vappr-ask small">
                      {plainAsk(approval)}
                      {because && <span className="vappr-because"> {because}.</span>}
                    </p>
                    <MoreDetails approval={approval} open={approval.id === selectedId} stage={stageOf(approval)} />
                  </article>
                </li>
              )
            })}
          </ul>
        )}
      </section>
    </>
  )
}

export default VisualApprovals
