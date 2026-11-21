import { NavLink } from 'react-router-dom'

import { ROLE_RANK } from '../data/agentPolicyData'
import { servicesNeedingAttention } from '../data/statusSummary'
import { useAdminState } from '../hooks/useAdminState'
import { useResponsePolicy } from '../hooks/useResponsePolicy'
import { useResponseState } from '../hooks/useResponseState'
import { useSocState } from '../hooks/useSocState'
import { useViewMode } from '../hooks/useViewMode'
import type { StatusTone } from '../utils/statusTone'

// Visual mode names the same pages in everyday words
const VISUAL_LABELS: Record<string, string> = {
  '/app/dashboard': 'Overview',
  '/app/alerts': 'Threats',
  '/app/cases': 'Investigations',
  '/app/incident': 'Actions taken',
  '/app/approvals': 'Waiting for you',
  '/app/configuration': 'Detection settings',
  '/app/response-policies': 'Rules for actions',
  '/app/user-management': 'People',
  '/app/audit-logs': 'History',
  '/app/service-panel': 'Health',
}

import AthenaAvatar from './AthenaAvatar'
import { NAV_ICONS, type NavIconName } from './navIcons'

const HOME = '/app/dashboard'

// Technical mode's dock names: short enough to sit under an icon; the link keeps the full name
const DOCK_LABELS: Record<string, string> = {
  '/app/cases': 'Cases',
  '/app/incident': 'Response',
  '/app/configuration': 'Config',
  '/app/response-policies': 'Policies',
  '/app/user-management': 'Users',
  '/app/audit-logs': 'Audit',
  '/app/service-panel': 'Services',
}

type SidebarProps = {
  role: 'Analyst' | 'Administrator'
  onLogout: () => void
  // The phone drawer's state lives in AppLayout, which also draws the hamburger first in the page
  open: boolean
  onClose: (returnFocus?: boolean) => void
}

type NavEntry = {
  to: string
  label: string
  icon: NavIconName
  count?: number
  // Badge label for screen readers, singular and plural
  countLabel?: [string, string]
  countTone?: StatusTone
}

const analystNav: NavEntry[] = [
  { to: '/app/dashboard', label: 'Dashboard', icon: 'ops' },
  {
    to: '/app/alerts',
    label: 'Alerts',
    icon: 'alerts',
    // Filled in from the live alert state when rendering
    count: 0,
    countLabel: ['open alert', 'open alerts'],
    countTone: 'danger',
  },
  {
    to: '/app/cases',
    label: 'Case Management',
    icon: 'cases',
    // Filled in from the live case state when rendering
    count: 0,
    countLabel: ['open case', 'open cases'],
    countTone: 'neutral',
  },
  { to: '/app/incident', label: 'Incident Response', icon: 'response' },
  {
    to: '/app/approvals',
    label: 'Approvals',
    icon: 'approvals',
    // Filled in from the requests this role can decide when rendering
    count: 0,
    countLabel: ['request waiting for you', 'requests waiting for you'],
    countTone: 'warn',
  },
]

const adminNav: NavEntry[] = [
  { to: '/app/dashboard', label: 'Dashboard', icon: 'home' },
  { to: '/app/configuration', label: 'Configuration', icon: 'config' },
  { to: '/app/response-policies', label: 'Response Policies', icon: 'policies' },
  {
    to: '/app/approvals',
    label: 'Approvals',
    icon: 'approvals',
    count: 0,
    countLabel: ['request waiting for you', 'requests waiting for you'],
    countTone: 'warn',
  },
  { to: '/app/user-management', label: 'User Management', icon: 'users' },
  { to: '/app/audit-logs', label: 'Audit Logs', icon: 'audit' },
  {
    to: '/app/service-panel',
    label: 'Service Panel',
    icon: 'panel',
    // Filled in from the one service inventory when rendering (shown only above 0)
    count: 0,
    countLabel: ['service needs attention', 'services need attention'],
    countTone: 'warn',
  },
]

function Sidebar({
  role,
  open: sidebarOpen,
  onClose,
}: SidebarProps) {
  const isAdmin = role === 'Administrator'
  const { alerts, cases } = useSocState()
  const { services } = useAdminState()
  const visual = useViewMode() === 'visual'
  const { approvals, actor } = useResponseState()
  const { unsavedChanges } = useResponsePolicy()

  // Requests still waiting that this person may decide: their role is high enough (a lead may
  // decide an analyst's too) and they did not ask for it themselves
  const waitingForYou = approvals.filter(
    (approval) =>
      approval.decision === 'Pending' &&
      ROLE_RANK[isAdmin ? 'soc_lead' : 'soc_analyst'] >= ROLE_RANK[approval.requiredRole] &&
      approval.recommendation.requestedBy !== actor?.id,
  ).length

  // Badges follow changes made this session (Close and Reopen, service checks, decisions)
  const liveCounts: Record<string, number> = {
    '/app/alerts': alerts.filter((alert) => alert.status === 'Open').length,
    '/app/cases': cases.filter((caseItem) => caseItem.status === 'Open').length,
    '/app/service-panel': servicesNeedingAttention(services),
    '/app/approvals': waitingForYou,
  }
  const counted = (isAdmin ? adminNav : analystNav).map((entry) =>
    entry.to in liveCounts ? { ...entry, count: liveCounts[entry.to] } : entry,
  )
  // The dock puts home (Athena) in the middle, with the other pages on either side
  const home = counted.find((entry) => entry.to === HOME)
  const others = counted.filter((entry) => entry.to !== HOME)
  const middle = Math.ceil(others.length / 2)
  const navEntries = home ? [...others.slice(0, middle), home, ...others.slice(middle)] : counted
  // Unsaved Permissions edits: shown as a text tag (not colour alone) and named in the link's accessible name
  const hasUnsaved = (to: string) => to === '/app/response-policies' && unsavedChanges > 0

  const fullLabel = (entry: { to: string; label: string }) =>
    visual ? VISUAL_LABELS[entry.to] ?? entry.label : entry.label

  const linkClass = (to: string) => ({ isActive }: { isActive: boolean }) =>
    ['side-item', to === HOME ? 'dock-home' : '', isActive ? 'active' : ''].filter(Boolean).join(' ')

  return (
    <>
      {/* Sidebar (its hamburger is the first thing in the page, drawn by AppLayout) */}
      <nav
        id="app-sidebar"
        className={
          sidebarOpen
            ? 'sidebar sidebar-open'
            : 'sidebar'
        }
        aria-label="Main"
      >
        <div className="side-title">
          {visual ? (isAdmin ? 'Running AthenaSec' : 'Your defence') : isAdmin ? 'Security management' : 'Analyst'}
        </div>

        {navEntries.map((entry) => (
          <NavLink
            key={entry.to}
            to={entry.to}
            className={linkClass(entry.to)}
            aria-label={[
              fullLabel(entry),
              entry.count ? `${entry.count} ${entry.countLabel?.[entry.count === 1 ? 0 : 1] ?? ''}`.trim() : '',
              hasUnsaved(entry.to) ? 'unsaved changes' : '',
            ]
              .filter(Boolean)
              .join(', ')}
            onClick={() => onClose()}
          >
            {entry.to === HOME ? (
              // Home is Athena herself, raised out of the dock
              <span className="dock-orb" aria-hidden="true">
                <AthenaAvatar size={52} />
              </span>
            ) : (
              <svg
                className="side-icon"
                width="17"
                height="17"
                viewBox="0 0 24 24"
                aria-hidden="true"
                focusable="false"
              >
                <path d={NAV_ICONS[entry.icon]} />
              </svg>
            )}

            {/* Unsaved Permissions edits: a text tag (not colour alone) on a second line, and the name says so too */}
            {/* The dock shows a short name; the full name stays in the link's text for anyone reading it */}
            <span className="side-label">
              <span aria-hidden="true">
                {visual ? VISUAL_LABELS[entry.to] ?? entry.label : DOCK_LABELS[entry.to] ?? entry.label}
              </span>
              <span className="visually-hidden">{fullLabel(entry)}</span>
            </span>

            {hasUnsaved(entry.to) && (
              <>
                <span className="side-break" aria-hidden="true" />
                <span className="unsaved-tag" aria-hidden="true">
                  <span className="unsaved-tag-dot" />
                  Unsaved
                </span>
              </>
            )}

            {entry.count !== undefined && entry.count > 0 && (
              <span
                className={`count ${entry.countTone ?? 'neutral'}`}
                aria-label={`${entry.count} ${
                  entry.countLabel?.[entry.count === 1 ? 0 : 1] ?? ''
                }`}
              >
                {entry.count}
              </span>
            )}
          </NavLink>
        ))}
      </nav>

      {/* Background overlay (below 1024px only) */}
      <div
        className={
          sidebarOpen
            ? 'sidebar-backdrop show'
            : 'sidebar-backdrop'
        }
        onClick={() => onClose(true)}
        aria-hidden="true"
      />
    </>
  )
}

export default Sidebar
