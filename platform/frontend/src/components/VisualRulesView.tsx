import { useId, useState, type FormEvent } from 'react'

import { ACTION_CATALOGUE, tier2Actions, type CatalogueRow } from '../data/agentPolicyData'
import { limitProblems, listChanges, protectedTargetRefusal } from '../data/policyEngine'
import { PLAIN_ACTIONS } from '../data/visualRulesData'
import { useAdminState } from '../hooks/useAdminState'
import { useResponsePolicy } from '../hooks/useResponsePolicy'
import type { Tier2ActionName } from '../types/policyTypes'
import type { ApprovalLimits, ResponsePolicy } from '../types/responsePoliciesTypes'

import PermissionsView from './PermissionsView'
import PlainIcon from './PlainIcon'

/*
  Visual mode's "Rules for actions": the same response policy and draft as
  the Technical Permissions tab, shown as three groups (on my own, ask first,
  never) with a friendly list of always-protected targets. Approval limits
  and the full editor stay in a disclosure at the bottom.
*/

type Group = 'own' | 'ask' | 'never'
type TargetKind = 'block' | 'isolate'

const GROUPS: Array<{ key: Group; title: string; intro: string; empty: string }> = [
  { key: 'own', title: 'I can do this on my own', intro: 'Safe things I just get on with.', empty: 'Nothing here yet.' },
  { key: 'ask', title: 'I ask first', intro: 'I wait for a person to say yes.', empty: 'Nothing here yet.' },
  { key: 'never', title: 'I will never do this', intro: 'Off limits, or switched off for now.', empty: 'Nothing is off limits.' },
]

const MOVES: Array<{ to: Group; label: string }> = [
  { to: 'own', label: 'On my own' },
  { to: 'ask', label: 'Ask first' },
  { to: 'never', label: 'Never' },
]

const TARGETS = {
  block: { key: 'neverBlock', title: 'Addresses I will never block', field: 'Address to protect', hint: 'An address or a range of addresses.' },
  isolate: { key: 'neverIsolate', title: 'Devices I will never cut off', field: 'Device name to protect', hint: 'The name of a device. Capitals do not matter.' },
} as const

function startingLimits(name: Tier2ActionName): ApprovalLimits {
  const spec = tier2Actions.find((action) => action.name === name)!

  return {
    defaultMinutes: spec.defaultMinutes,
    maxMinutes: spec.maxMinutes,
    approver: spec.approver,
    windowMinutes: spec.approvalWindowMinutes,
    minRisk: spec.floor.risk,
  }
}

function VisualRulesView() {
  const { responsePolicy, saveResponsePolicy } = useAdminState()
  const { draft: storedDraft, editDraft, discardDraft, loaded, loadError } = useResponsePolicy()
  const draft: ResponsePolicy = storedDraft ?? responsePolicy

  const [message, setMessage] = useState('')
  const [saving, setSaving] = useState(false)
  const [adding, setAdding] = useState<TargetKind | null>(null)
  const [addValue, setAddValue] = useState('')
  const [addError, setAddError] = useState('')
  const statusId = useId()

  const dirty = listChanges(responsePolicy, draft).length

  function edit(change: (next: ResponsePolicy) => void) {
    editDraft(change)
    setMessage('')
  }

  const whitelisted = new Map(draft.whitelist.map((entry) => [entry.action, entry]))
  const blacklisted = new Map(draft.blacklist.map((entry) => [entry.action, entry]))

  function groupOf(row: CatalogueRow): Group {
    const entry = whitelisted.get(row.key)

    if (!entry || row.tier === 3) {
      return 'never'
    }

    return entry.mode === 'Automatic' ? 'own' : 'ask'
  }

  // An action's one possible "yes" group: Tier 1 runs on its own, Tier 2 always needs a person
  const homeOf = (row: CatalogueRow): Group | null => (row.tier === 1 ? 'own' : row.tier === 2 ? 'ask' : null)

  function moveTo(row: CatalogueRow, to: Group) {
    edit((next) => {
      next.whitelist = next.whitelist.filter((item) => item.action !== row.key)

      if (to === 'never') {
        if (!next.blacklist.some((item) => item.action === row.key)) {
          next.blacklist.push({ action: row.key, required: false })
        }

        return
      }

      next.blacklist = next.blacklist.filter((item) => item.action !== row.key)
      next.whitelist.push(
        row.tier === 2
          ? { action: row.key, mode: 'Needs approval', limits: startingLimits(row.key as Tier2ActionName) }
          : { action: row.key, mode: 'Automatic' },
      )
    })
  }

  function discard() {
    discardDraft()
    setMessage('')
    setAdding(null)
    setAddError('')
  }

  async function save() {
    if (saving) {
      return
    }

    if (!loaded) {
      setMessage(`Not saved: the rules have not loaded yet${loadError ? ` (${loadError})` : ''}.`)
      return
    }

    const problems = draft.whitelist.filter(
      (entry) => entry.limits && Object.keys(limitProblems(entry.action as Tier2ActionName, entry.limits)).length > 0,
    ).length

    if (problems > 0) {
      setMessage('Not saved: a limit is past what the policy allows. Open "Fine tuning" below to fix it.')
      return
    }

    setSaving(true)
    setMessage(dirty > 0 ? 'Saving…' : '')
    const refusal = await saveResponsePolicy(draft)
    setSaving(false)
    setMessage(refusal ? `Not saved: ${refusal}` : dirty > 0 ? 'Saved. The change is in the history.' : 'Nothing to save.')
  }

  function startAdding(kind: TargetKind) {
    setAdding(adding === kind ? null : kind)
    setAddValue('')
    setAddError('')
  }

  function submitTarget(event: FormEvent<HTMLFormElement>, kind: TargetKind) {
    event.preventDefault()

    const problem = protectedTargetRefusal(kind, addValue, draft[TARGETS[kind].key])

    if (problem) {
      setAddError(problem)
      return
    }

    const value = addValue.trim()

    edit((next) => {
      next[TARGETS[kind].key].push({ value, label: 'Added by an administrator', required: false })
    })
    setAdding(null)
    setAddValue('')
    setAddError('')
  }

  const rows = ACTION_CATALOGUE.filter((row) => row.tier !== 3 || blacklisted.has(row.key) || !whitelisted.has(row.key))
  const byGroup: Record<Group, CatalogueRow[]> = { own: [], ask: [], never: [] }

  rows.forEach((row) => byGroup[groupOf(row)].push(row))

  return (
    <div className="vr">
      {loadError && (
        <div className="notice" role="alert">
          The rules could not be loaded: {loadError}
        </div>
      )}

      <div className="vr-bar">
        <p className="vr-unsaved" role="status" id={statusId} data-dirty={dirty > 0}>
          {dirty === 0 ? 'All saved. Nothing is waiting.' : `${dirty} ${dirty === 1 ? 'change is' : 'changes are'} waiting to be saved.`}
        </p>
        <button className="btn" type="button" onClick={discard} disabled={dirty === 0}>
          Undo changes
        </button>
        <button className="btn primary" type="button" onClick={() => void save()} disabled={dirty === 0 || saving} aria-describedby={statusId}>
          {saving ? 'Saving…' : 'Save changes'}
        </button>
      </div>

      {message && (
        <div className="notice" role="status">
          {message}
        </div>
      )}

      <ul className="vhome-tiles vr-tiles" aria-label="Rules in numbers">
        <li className="vtile vtile-own">
          <span className="vtile-value">{byGroup.own.length}</span>
          <span className="vtile-label">things I do on my own</span>
        </li>
        <li className="vtile vtile-ask">
          <span className="vtile-value">{byGroup.ask.length}</span>
          <span className="vtile-label">things I ask about first</span>
        </li>
        <li className="vtile vtile-never">
          <span className="vtile-value">{byGroup.never.length}</span>
          <span className="vtile-label">things I will never do</span>
        </li>
      </ul>

      <div className="vr-cols">
        {GROUPS.map((group) => (
          <section key={group.key} className={`vr-col vr-col-${group.key}`} aria-labelledby={`vr-${group.key}`}>
            <h2 id={`vr-${group.key}`}>{group.title}</h2>
            <p className="vr-intro">{group.intro}</p>

            {byGroup[group.key].length === 0 ? (
              <p className="vr-empty">{group.empty}</p>
            ) : (
              <ul className="vr-cards">
                {byGroup[group.key].map((row) => {
                  const plain = PLAIN_ACTIONS[row.key] ?? { title: row.key, sentence: row.does || row.action, icon: 'shield' as const }
                  const locked = blacklisted.get(row.key)?.required === true
                  const home = homeOf(row)
                  const current = groupOf(row)
                  const off = !whitelisted.has(row.key) && !blacklisted.has(row.key) && row.tier !== 3

                  return (
                    <li key={row.key} className="vr-card" data-action={row.key}>
                      <span className="vr-card-icon" aria-hidden="true">
                        <PlainIcon name={plain.icon} />
                      </span>
                      <div className="vr-card-text">
                        <h3>{plain.title}</h3>
                        <p>{plain.sentence}</p>
                        {off && <p className="vr-note">Switched off for now.</p>}
                        {locked && <p className="vr-note">Locked by the security policy.</p>}
                      </div>

                      <div className="vr-move" role="group" aria-label={`Where should I put "${plain.title}"?`}>
                        {MOVES.map((move) => {
                          const blocked = locked || (move.to !== 'never' && move.to !== home)
                          const reason = locked
                            ? 'Locked by the security policy'
                            : move.to === 'own'
                              ? 'This one always needs a person to say yes'
                              : 'This one cannot run without a person yet'

                          return (
                            <button
                              key={move.to}
                              type="button"
                              className="vr-move-btn"
                              data-to={move.to}
                              aria-pressed={current === move.to}
                              disabled={blocked}
                              title={blocked ? reason : undefined}
                              onClick={() => current !== move.to && moveTo(row, move.to)}
                            >
                              {move.label}
                            </button>
                          )
                        })}
                      </div>
                    </li>
                  )
                })}
              </ul>
            )}
          </section>
        ))}
      </div>

      <section className="vr-protected" aria-labelledby="vrProtected">
        <h2 id="vrProtected">Always protected</h2>
        <p className="vr-intro">Even when I am allowed to act, I will never touch these.</p>

        <div className="vr-protected-grid">
          {(['block', 'isolate'] as const).map((kind) => {
            const spec = TARGETS[kind]
            const formId = `vr-add-${kind}`

            return (
              <div key={kind} className="vr-protected-box" data-targets={kind}>
                <h3>{spec.title}</h3>

                <ul className="vr-chips">
                  {draft[spec.key].map((target) => (
                    <li key={target.value} className="vr-chip">
                      <PlainIcon name="shield" size={18} />
                      <span className="vr-chip-text">
                        {target.value}
                        <small>{target.label}</small>
                      </span>
                      {target.required ? (
                        <span className="vr-chip-lock">Built in</span>
                      ) : (
                        <button
                          type="button"
                          className="vr-chip-x"
                          aria-label={`Stop protecting ${target.value}`}
                          onClick={() =>
                            edit((next) => {
                              next[spec.key] = next[spec.key].filter((item) => item.value !== target.value)
                            })
                          }
                        >
                          ×
                        </button>
                      )}
                    </li>
                  ))}
                </ul>

                <button className="btn small" type="button" aria-expanded={adding === kind} aria-controls={formId} onClick={() => startAdding(kind)}>
                  + Protect another
                </button>

                {adding === kind && (
                  <form className="vr-add" id={formId} onSubmit={(event) => submitTarget(event, kind)} noValidate>
                    <label className="form-label" htmlFor={`${formId}-value`}>
                      {spec.field}
                    </label>
                    <input
                      className="field-input"
                      id={`${formId}-value`}
                      name={`${formId}-value`}
                      value={addValue}
                      onChange={(event) => setAddValue(event.target.value)}
                      autoComplete="off"
                      spellCheck={false}
                      aria-invalid={addError ? true : undefined}
                      aria-describedby={`${formId}-hint`}
                    />
                    <p className="approval-hint" id={`${formId}-hint`}>
                      {spec.hint}
                    </p>
                    {addError && (
                      <p className="approval-message perm-error" role="alert">
                        {addError}
                      </p>
                    )}
                    <div className="vr-add-buttons">
                      <button className="btn small primary" type="submit">
                        Add
                      </button>
                      <button className="btn small ghost" type="button" onClick={() => startAdding(kind)}>
                        Cancel
                      </button>
                    </div>
                  </form>
                )}
              </div>
            )
          })}
        </div>
      </section>

      <details className="vr-more">
        <summary>Fine tuning: limits, history and every setting</summary>
        <div className="vr-more-body">
          <PermissionsView actionsSlot={null} />
        </div>
      </details>
    </div>
  )
}

export default VisualRulesView
