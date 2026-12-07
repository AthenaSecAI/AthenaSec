import { useEffect, useState } from 'react'
import {
  Navigate,
  Route,
  Routes,
  useNavigate,
} from 'react-router-dom'

import AppLayout from './components/AppLayout'
import LogoutConfirm from './components/LogoutConfirm'
import ResponsePolicyProvider from './components/ResponsePolicyProvider'

import LoginPage from './pages/LoginPage'
import MfaPage from './pages/MfaPage'
import NewPasswordPage from './pages/NewPasswordPage'
import MfaSetupPage from './pages/MfaSetupPage'

import AnalystDashboardPage from './pages/AnalystDashboardPage'
import AdminDashboardPage from './pages/AdminDashboardPage'
import AlertsPage from './pages/AlertsPage'
import CasesPage from './pages/CasesPage'
import IncidentResponsePage from './pages/IncidentResponsePage'
import ConfigurationPage from './pages/ConfigurationPage'
import ResponsePoliciesPage from './pages/ResponsePoliciesPage'
import CopilotPage from './pages/CopilotPage'
import KnowledgePage from './pages/KnowledgePage'
import UserManagementPage from './pages/UserManagementPage'
import AuditLogsPage from './pages/AuditLogsPage'
import ServicePanelPage from './pages/ServicePanelPage'
import SettingsPage from './pages/SettingsPage'
import ProfilePage from './pages/ProfilePage'

import { usePageTitle } from './hooks/usePageTitle'
import { ApiError, api, setCsrfToken } from './api/client'
import type { ApiSession } from './api/apiTypes'
import LiveApprovals from './components/LiveApprovals'
import LiveDataProvider from './components/LiveDataProvider'

import { AUTH_STORAGE_KEY } from './data/appData'

import type {
  AuthenticatedUser,
  Role,
} from './types/appTypes'

type PendingSignIn = { email: string; challenge: string }

function App() {
  const routerNavigate = useNavigate()
  usePageTitle()

  const [checkingSession, setCheckingSession] = useState(true)
  const [sessionError, setSessionError] = useState<string | null>(null)
  const [sessionAttempt, setSessionAttempt] = useState(0)
  const [currentUser, setCurrentUser] = useState<AuthenticatedUser | null>(null)
  const [pendingUser, setPendingUser] =
    useState<PendingSignIn | null>(null)

  // Live mode: signed in with a temporary password, so a new one comes before the console
  const [mustChangePassword, setMustChangePassword] = useState(false)
  // Live mode, new account: after the password, they connect their authenticator app
  const [mfaSetupRequired, setMfaSetupRequired] = useState(false)

  const [logoutConfirmationOpen, setLogoutConfirmationOpen] =
    useState(false)

  const role: Role =
    currentUser?.role ?? 'Analyst'

  useEffect(() => {
    let cancelled = false
    localStorage.removeItem(AUTH_STORAGE_KEY)

    api<ApiSession>('/auth/me')
      .then((session) => {
        if (cancelled) return
        setCsrfToken(session.csrf_token)
        setCurrentUser(session.user)
        setMustChangePassword(Boolean(session.must_change_password))
        setMfaSetupRequired(Boolean(session.mfa_setup_required))
      })
      .catch((error: unknown) => {
        if (cancelled || (error instanceof ApiError && error.status === 401)) return
        setSessionError(error instanceof Error ? error.message : 'The session could not be checked.')
      })
      .finally(() => {
        if (!cancelled) setCheckingSession(false)
      })

    return () => { cancelled = true }
  }, [sessionAttempt])

  async function handleLogin(
    email: string,
    password: string,
  ): Promise<string | null> {
    const normalizedEmail =
      email.trim().toLowerCase()

    try {
      const result = await api<{ challenge: string } | ApiSession>('/auth/login', {
        method: 'POST',
        body: { email: normalizedEmail, password },
      })

      // A new account has no authenticator app yet: straight to choosing a password and
      // scanning a QR code, instead of asking for a code it cannot have
      if ('csrf_token' in result) {
        setCsrfToken(result.csrf_token)
        setMustChangePassword(Boolean(result.must_change_password))
        setMfaSetupRequired(Boolean(result.mfa_setup_required))
        finishSignIn(result.user)
        return null
      }

      const { challenge } = result
      setPendingUser({ email: normalizedEmail, challenge })
      routerNavigate('/mfa')
      return null
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        return 'Invalid email or password'
      }

      if (error instanceof ApiError && error.status === 503) {
        return 'Sign-in is not set up on the server yet. Ask an administrator.'
      }

      return error instanceof Error ? error.message : 'Sign-in failed.'
    }
  }

  function finishSignIn(user: AuthenticatedUser) {
    setCurrentUser(user)
    setPendingUser(null)

    routerNavigate('/app/dashboard', {
      replace: true,
    })
  }

  async function handleMfaVerify(code: string): Promise<string | null> {
    if (!pendingUser) {
      routerNavigate('/login', {
        replace: true,
      })
      return null
    }

    try {
      const session = await api<ApiSession>('/auth/mfa', {
        method: 'POST',
        body: { challenge: pendingUser.challenge, code },
      })

      setCsrfToken(session.csrf_token)
      setMustChangePassword(Boolean(session.must_change_password))
      setMfaSetupRequired(Boolean(session.mfa_setup_required))
      finishSignIn(session.user)
      return null
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        return 'Invalid or expired code. Sign in again if this keeps happening.'
      }

      return error instanceof Error ? error.message : 'Verification failed.'
    }
  }

  function logout() {
    setLogoutConfirmationOpen(false)
    api('/auth/logout', { method: 'POST' }).catch(() => {})
    setCsrfToken(null)

    setCurrentUser(null)
    setPendingUser(null)
    setMustChangePassword(false)
    setMfaSetupRequired(false)

    localStorage.removeItem(AUTH_STORAGE_KEY)

    routerNavigate('/login', {
      replace: true,
    })
  }

  function requestLogout() {
    setLogoutConfirmationOpen(true)
  }

  function renderWorkspace() {
    if (!currentUser) {
      return (
        <Navigate
          to="/login"
          replace
        />
      )
    }

    if (mustChangePassword) {
      return (
        <NewPasswordPage
          name={currentUser.name}
          onDone={() => setMustChangePassword(false)}
          onLogout={logout}
        />
      )
    }

    if (mfaSetupRequired) {
      return (
        <MfaSetupPage
          name={currentUser.name}
          email={currentUser.email}
          onDone={(session) => {
            setCurrentUser(session.user)
            setMfaSetupRequired(false)
          }}
          onLogout={logout}
        />
      )
    }

    return (
      <>
        <AppLayout
          role={currentUser.role}
          userName={currentUser.name}
          userEmail={currentUser.email}
          onLogout={requestLogout}
        >
          <Routes>
            <Route
              index
              element={
                <Navigate
                  to="dashboard"
                  replace
                />
              }
            />

            <Route path="athena" element={<Navigate to="/app/copilot" replace />} />
            <Route path="copilot" element={<CopilotPage role={role} live />} />
            <Route
              path="knowledge"
              element={
                role === 'Administrator' ? (
                  <KnowledgePage live />
                ) : (
                  <Navigate to="/app/dashboard" replace />
                )
              }
            />

            <Route
              path="dashboard"
              element={
                role === 'Administrator' ? (
                  <AdminDashboardPage />
                ) : (
                  <AnalystDashboardPage />
                )
              }
            />

            <Route
              path="alerts"
              element={
                role === 'Analyst' ? (
                  <AlertsPage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="cases"
              element={
                role === 'Analyst' ? (
                  <CasesPage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="incident"
              element={
                role === 'Analyst' ? (
                  <IncidentResponsePage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            {/* Both roles open the queue; what each can decide is the page's own rule */}
            <Route
              path="approvals"
              element={<LiveApprovals administrator={role === 'Administrator'} />}
            />

            <Route
              path="configuration"
              element={
                role === 'Administrator' ? (
                  <ConfigurationPage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="response-policies"
              element={
                role === 'Administrator' ? (
                  <ResponsePoliciesPage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="user-management"
              element={
                role === 'Administrator' ? (
                  <UserManagementPage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="audit-logs"
              element={
                role === 'Administrator' ? (
                  <AuditLogsPage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="system-health"
              element={
                role === 'Administrator' ? (
                  // System Health is the Service Panel's "System health" tab now; old links land there
                  <Navigate
                    to="/app/service-panel?view=health"
                    replace
                  />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="service-panel"
              element={
                role === 'Administrator' ? (
                  <ServicePanelPage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="settings"
              element={
                role === 'Administrator' ? (
                  <SettingsPage />
                ) : (
                  <Navigate
                    to="/app/dashboard"
                    replace
                  />
                )
              }
            />

            <Route
              path="profile"
              element={
                <ProfilePage
                  userName={currentUser.name}
                  userEmail={currentUser.email}
                  role={currentUser.role}
                />
              }
            />

            <Route
              path="*"
              element={
                <Navigate
                  to="/app/dashboard"
                  replace
                />
              }
            />
          </Routes>
        </AppLayout>

        <LogoutConfirm
          open={logoutConfirmationOpen}
          onCancel={() =>
            setLogoutConfirmationOpen(false)
          }
          onConfirm={logout}
        />
      </>
    )
  }

  if (checkingSession) {
    return (
      <p className="app-connecting" role="status">
        Connecting to AthenaSec…
      </p>
    )
  }

  if (sessionError) {
    return (
      <div className="app-connecting">
        <p role="alert">{sessionError}</p>
        <button className="btn primary" onClick={() => {
          setSessionError(null)
          setCheckingSession(true)
          setSessionAttempt((attempt) => attempt + 1)
        }}>Retry connection</button>
      </div>
    )
  }

  return (
    <LiveDataProvider key={currentUser?.email ?? ''} role={currentUser?.role ?? null}>
    {/* The approval flow sits above the routes, so a request survives signing out and in as someone else */}
    <ResponsePolicyProvider userKey={currentUser?.email ?? null}>
    <Routes>
      <Route
        path="/"
        element={
          <Navigate
            to={
              currentUser
                ? '/app/dashboard'
                : '/login'
            }
            replace
          />
        }
      />

      <Route
        path="/login"
        element={
          currentUser ? (
            <Navigate
              to="/app/dashboard"
              replace
            />
          ) : (
            <LoginPage
              onSignIn={handleLogin}
            />
          )
        }
      />

      <Route
        path="/mfa"
        element={
          pendingUser ? (
            <MfaPage
              onVerify={handleMfaVerify}
              accountEmail={pendingUser.email}
            />
          ) : (
            <Navigate
              to="/login"
              replace
            />
          )
        }
      />

      <Route
        path="/app/*"
        element={renderWorkspace()}
      />

      <Route
        path="*"
        element={
          <Navigate
            to={
              currentUser
                ? '/app/dashboard'
                : '/login'
            }
            replace
          />
        }
      />
    </Routes>
    </ResponsePolicyProvider>
    </LiveDataProvider>
  )
}

export default App
