import { OUTCOME_LABELS } from '../data/agentPolicyData'
import { PLAIN_ATTACK, PLAIN_SEVERITY, SEVERITY_SCALE, plainPlace } from '../data/plainLanguageData'
import type { AlertRecord } from '../types/alertsTypes'
import type { Assessment } from '../types/policyTypes'
import type { TimelineStep } from '../types/uiTypes'

import Timeline from './Timeline'

type PlainAlertStoryProps = {
  alert: AlertRecord
  assessment?: Assessment
  nextSteps: string[]
  timeline: TimelineStep[]
  responseNote: string
}

/*
  Visual mode's alert details: three short chapters a non-specialist can
  follow (what happened, how serious, what AthenaSec suggests), then the
  timeline. Same alert, same facts as the Technical tabs.
*/
function PlainAlertStory({ alert, assessment, nextSteps, timeline, responseNote }: PlainAlertStoryProps) {
  const level = SEVERITY_SCALE.indexOf(alert.severity)

  return (
    <div className="plain-story">
      <section className="plain-chapter" aria-labelledby="plainWhat">
        <h3 id="plainWhat">What happened</h3>
        <p>
          {PLAIN_ATTACK[alert.attackGroup].meaning} It was seen on {plainPlace(alert.endpoint)} at {alert.time}.
        </p>
        <p className="plain-quote">{alert.summary}</p>
      </section>

      <section className="plain-chapter" aria-labelledby="plainHow">
        <h3 id="plainHow">How serious</h3>
        <div
          className="plain-scale"
          role="img"
          aria-label={`${alert.severity}: ${PLAIN_SEVERITY[alert.severity]}. Risk ${alert.risk} out of 100.`}
        >
          {SEVERITY_SCALE.map((step, index) => (
            <span
              key={step}
              className={`plain-scale-step${index <= level ? ' on' : ''}${index === level ? ' current' : ''} sev-${step.toLowerCase()}`}
            >
              <span>{PLAIN_SEVERITY[step]}</span>
            </span>
          ))}
        </div>
      </section>

      <section className="plain-chapter" aria-labelledby="plainNext">
        <h3 id="plainNext">What AthenaSec suggests</h3>
        {assessment && <p className="plain-suggestion">{OUTCOME_LABELS[assessment.outcome]}</p>}
        {nextSteps.length > 0 && (
          <ol className="plain-steps">
            {nextSteps.slice(0, 3).map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        )}
        <p className="plain-note">{responseNote}</p>
      </section>

      <section className="plain-chapter" aria-labelledby="plainWhen">
        <h3 id="plainWhen">So far</h3>
        <Timeline steps={timeline} label={`${alert.attackType} timeline`} />
      </section>
    </div>
  )
}

export default PlainAlertStory
