# Frontend: the AthenaSec console

React 19 · TypeScript · Vite · react-router-dom.

The web console analysts and admins use.

## Backend and sign-in

The console checks the current session with the backend before opening the sign-in page or workspace. Accounts use backend authentication and two-factor codes. If the session check fails because the service is unavailable, the console displays the error and offers a retry.

Vite forwards `/api` to the existing backend at `http://127.0.0.1:8010` by default. Set `ATHENASEC_BACKEND_URL` before starting Vite to point a local checkout at its own backend. The systemd website unit supplies the installed production target.

| Page | Backend functionality |
| --- | --- |
| Alerts, Cases | Close/reopen, "Assign to me", ticking a case's recommended actions |
| Incident Response | The actions the backend actually ran, with approval, result, verification and rollback |
| Approvals | Pending requests and the approve/reject decision |
| Response Policies | The whitelist and blacklist the agent enforces |
| User Management | Create, edit, suspend/reactivate, delete, reset password, reset two-factor. A new account or a reset shows the one-time sign-in details (temporary password and/or a QR code for the authenticator app). Someone signing in with a temporary password must choose their own before the console opens. |
| Configuration | System values; the correlation window is used by alert correlation |
| Settings, Profile | Saved per account; Profile also has Change password and your real sign-in activity |
| System Health, Service Panel | The backend's real health checks (Refresh / Check run them again) |
| Audit Logs | The backend's tamper-evident audit trail |

A change the backend refuses is put back on screen and the reason shown at the bottom right.

What live mode cannot show, because the backend does not have it: the VM's processor, memory and disk figures (the desktop Service Panel on the VM shows them), and notification delivery (the choices are saved; sending them is not connected).

## Run it

```
npm install
npm run dev         http://localhost:5173
npm run build       type-check and production build
npm run lint
```


## Folders

| Folder | What it is |
| --- | --- |
| `src/App.tsx` | Routing and backend session handling. |
| `src/api/` | Talking to the backend: `client.ts` (requests, session, CSRF), `apiTypes.ts` (backend shapes), `adapters.ts` (backend records to page records). |
| `src/components/LiveDataProvider.tsx` | Loads alerts, cases, users, audit and health from the backend every 30 seconds. |
| `src/components/LiveApprovals.tsx` | The Approvals page in live mode: real requests, approve or reject. |
| `src/pages/` | One file per page: dashboards, alerts, cases, approvals, response policies, audit logs, users, settings. |
| `src/components/` | Shared building blocks: layout (sidebar, top bar), badges, tables, dialogs, and the state providers. |
| `src/data/` | UI labels, state transformations, and legacy prototype fixtures. |
| `src/hooks/` | Shared React hooks and contexts. |
| `src/types/` | TypeScript types. |
| `src/utils/` | Small helper functions. |
| `src/styles/` | CSS. |
| `public/` | Static files served as-is. |
| `scripts/` | Browser checks (`npm run verify:ui`, `verify:policy`, `verify:panel`). Needs the dev server running. |
| `design/` | The agent action policy PDF and its open gaps, and `website-logic.md`, which explains how the pages and data fit together. |
| `src/styles/athenasec.css` | The whole look: purple and charcoal colour tokens at the top, then layout and components. Change colours here. |


## Isolated browser checks

Build the console and run `npm run verify:ui` with Playwright and Chromium available.
The verifier starts a loopback preview and intercepts the API with isolated fixtures.
It covers session recovery, stale data, evidence, response status, policy editing and health.
The `verify:policy` and `verify:panel` commands run the same acceptance checks.
For external test dependencies, point `TEST_BROWSER_MODULES` to their `node_modules` directory.
Set `TEST_PORTABLE_CHROMIUM=1` to use an installed `@sparticuz/chromium` package for the checks.
