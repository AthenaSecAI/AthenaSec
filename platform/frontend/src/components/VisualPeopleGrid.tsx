import type { CSSProperties } from 'react'

import { PEOPLE_SHOW_OPTIONS, ROLE_WORDS, avatarTone, initials, needsAttention, type PeopleShow } from '../data/visualPeopleData'
import type { UserRecord } from '../types/userManagementTypes'

import OverflowMenu from './OverflowMenu'

type VisualPeopleGridProps = {
  users: UserRecord[]
  shown: UserRecord[]
  query: string
  show: PeopleShow
  isLive: boolean
  selfReason: string
  isSelf: (user: UserRecord) => boolean
  onQuery: (value: string) => void
  onShow: (value: PeopleShow) => void
  onReset: () => void
  onView: (user: UserRecord) => void
  onEdit: (user: UserRecord) => void
  onResetPassword: (user: UserRecord) => void
  onResetMfa: (user: UserRecord) => void
  onRequireMfa: (user: UserRecord) => void
  onToggle: (user: UserRecord) => void
  onDelete: (user: UserRecord) => void
}

/*
  Visual mode's People page: three counted tiles, two friendly controls,
  then one card per person. Every Technical row action sits in the
  card's "Manage" menu, and the same handlers and dialogs run.
*/
function VisualPeopleGrid(props: VisualPeopleGridProps) {
  const { users, shown, query, show, isLive, selfReason, isSelf } = props

  const withTwoStep = users.filter((user) => user.mfaEnabled).length
  const attention = users.filter(needsAttention).length

  const tiles = [
    { key: 'people', value: users.length, label: users.length === 1 ? 'person can sign in' : 'people have an account', icon: 'people' },
    {
      key: 'twostep',
      value: `${withTwoStep}/${users.length}`,
      label: 'use two-step sign-in',
      icon: 'lock',
    },
    {
      key: 'attention',
      value: attention,
      label: attention === 1 ? 'person needs attention' : 'people need attention',
      icon: 'flag',
    },
  ]

  return (
    <>
      <ul className="vhome-tiles vpeople-tiles" aria-label="People in numbers">
        {tiles.map((tile, index) => (
          <li key={tile.key} style={{ '--i': index } as CSSProperties}>
            <div className={`vtile vtile-${tile.key}`}>
              <span className="vtile-icon" aria-hidden="true">
                <svg viewBox="0 0 32 32" width="28" height="28" focusable="false">
                  {tile.icon === 'people' && (
                    <>
                      <circle cx="12" cy="11" r="4" />
                      <path d="M4 26c0-5 3.5-8 8-8s8 3 8 8" />
                      <circle cx="23" cy="12" r="3" />
                      <path d="M22 18c4 0 6 2.5 6 6" />
                    </>
                  )}
                  {tile.icon === 'lock' && (
                    <>
                      <rect x="6" y="14" width="20" height="13" rx="3" />
                      <path d="M10 14V10a6 6 0 0 1 12 0v4" />
                    </>
                  )}
                  {tile.icon === 'flag' && <path d="M7 27V5m0 2h16l-3 5 3 5H7" />}
                </svg>
              </span>
              <strong className="vtile-value">{tile.value}</strong>
              <span className="vtile-label">{tile.label}</span>
            </div>
          </li>
        ))}
      </ul>

      <div className="vpeople-controls">
        <input
          className="field-input"
          type="search"
          name="userSearch"
          autoComplete="off"
          aria-label="Search people"
          placeholder="Search by name or email"
          value={query}
          onChange={(event) => props.onQuery(event.target.value)}
        />

        <select
          className="select-input"
          name="peopleShow"
          autoComplete="off"
          aria-label="Show"
          value={show}
          onChange={(event) => props.onShow(event.target.value as PeopleShow)}
        >
          {PEOPLE_SHOW_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              Show: {option.label}
            </option>
          ))}
        </select>

        <span className="vpeople-count" role="status">
          {shown.length} {shown.length === 1 ? 'person' : 'people'} shown
        </span>
      </div>

      {shown.length === 0 ? (
        <div className="empty vpeople-empty">
          <strong>Nobody matches that</strong>
          <p className="sub">Try a different name, or show everyone.</p>
          <button className="btn primary" type="button" onClick={props.onReset}>
            Show everyone
          </button>
        </div>
      ) : (
        <ul className="vpeople-grid" aria-label="People">
          {shown.map((user, index) => {
            const self = isSelf(user)
            const role = ROLE_WORDS[user.role]

            return (
              <li
                key={user.id}
                className={`vperson${user.mfaEnabled ? '' : ' is-missing'}${user.status === 'Suspended' ? ' is-suspended' : ''}`}
                style={{ '--i': index } as CSSProperties}
                data-search-record
                data-page-target="user-management"
                data-record-id={user.id}
              >
                <div className="vperson-head">
                  <span className={`vperson-avatar vp-tone-${avatarTone(user.name)}`} aria-hidden="true">
                    {initials(user.name)}
                  </span>
                  <div className="vperson-who">
                    <h2 className="vperson-name">
                      {user.name}
                      {self && <span className="vperson-you">You</span>}
                    </h2>
                    <p className="vperson-role">
                      <strong>{role.title}</strong>
                      <span>{role.meaning}</span>
                    </p>
                  </div>
                </div>

                <p className="vperson-email">{user.email}</p>

                <div className="vperson-badges">
                  <span className={`vperson-badge ${user.mfaEnabled ? 'on' : 'off'}`} data-field="mfa">
                    {user.mfaEnabled ? 'Two-step sign-in on' : 'Two-step sign-in missing'}
                  </span>
                  <span className={`vperson-badge ${user.status === 'Active' ? 'active' : 'paused'}`} data-field="status">
                    {user.status === 'Active' ? 'Active' : 'Suspended'}
                  </span>
                </div>

                <p className="vperson-last">Last signed in: {user.lastLogin}</p>

                <div className="vperson-actions">
                  {!user.mfaEnabled && (
                    <button className="btn small vperson-fix" type="button" onClick={() => props.onRequireMfa(user)}>
                      Turn on two-step
                    </button>
                  )}

                  <OverflowMenu
                    className="vperson-manage"
                    label={`Manage ${user.name}`}
                    disabledReason={selfReason}
                    items={[
                      { label: 'View details', onSelect: () => props.onView(user) },
                      { label: 'Edit', onSelect: () => props.onEdit(user) },
                      { label: 'Reset password', onSelect: () => props.onResetPassword(user) },
                      ...(isLive
                        ? [{ label: 'Reset two-step sign-in', onSelect: () => props.onResetMfa(user) }]
                        : []),
                      ...(user.mfaEnabled
                        ? []
                        : [{ label: 'Turn on two-step sign-in', onSelect: () => props.onRequireMfa(user) }]),
                      {
                        label: user.status === 'Active' ? 'Suspend' : 'Activate',
                        onSelect: () => props.onToggle(user),
                        disabled: self,
                        destructive: user.status === 'Active',
                      },
                      { label: 'Delete', onSelect: () => props.onDelete(user), disabled: self, destructive: true },
                    ]}
                  />
                </div>
              </li>
            )
          })}
        </ul>
      )}
    </>
  )
}

export default VisualPeopleGrid
