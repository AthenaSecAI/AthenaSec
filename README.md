# AthenaSec

AthenaSec is an AI-assisted security operations platform for small organisations.
Wazuh detects suspicious activity, the AthenaSec agent investigates each alert and
proposes a response, a person approves any risky action, and Cortex carries it out.
Everything the agent and every operator does is written to a tamper-evident audit trail.

## Project Links

- **Live Landing Page:** [AthenaSec](https://athenasecai.github.io/landing/)
- **Project Poster:**

![AthenaSec Project Poster](assets/Poster%20AthenaSec.jpeg)

---

This README has two parts:

1. [Running the code](#part-1-running-the-code): for developers and markers.
2. [User guide](#part-2-user-guide): how analysts and administrators use the system.

---

## Repository layout

```
AthenaSec/
├── platform/
│   ├── backend/          AI agent and API (Python 3.14, FastAPI, LangGraph, PostgreSQL)
│   ├── frontend/         Web console for analysts and admins (React, TypeScript, Vite)
│   ├── infrastructure/   Installer, MISP, Cortex, Ollama and service panel for the Ubuntu VM
│   └── SERVER_RUNBOOK.md Full install and operations guide for the team server
├── scripts/              Wazuh forwarder, host responders, SSH telemetry, Docker stacks
└── documents/            Design notes, contracts, test matrix
```

How the parts connect:

```
Wazuh alert ──► backend (agent investigates, scores risk, checks policy)
                   ├── MISP ........ threat intelligence lookups
                   ├── Ollama ...... local language model for analysis
                   ├── Cortex ...... carries out approved actions (block IP, isolate host)
                   └── PostgreSQL .. users, sessions, approvals, audit trail
                   │
frontend ◄─────────┘  analysts review alerts and approve actions; admins set the policy
```

---

## Part 1: Running the code

### Requirements

| Tool | Version | Used for |
| --- | --- | --- |
| Python | 3.14 | Backend |
| Node.js | 22 or newer | Frontend |
| PostgreSQL | 16 (or Docker to run it) | Database |
| Ollama | recent, with model `qwen3:4b` | The agent's language model |

Wazuh, MISP and Cortex are optional for a local run. Without them the agent uses mock
evidence and does not execute any action.

### Quick look without a backend (demo mode)

To see the console with sample data only:

```bash
cd platform/frontend
npm install
npm run dev
```

Open http://localhost:5173. The login page says it is in demo mode. Sign in with
`analyst@athenasec.com` / `analyst123` or `admin@athenasec.com` / `admin123`, and code `123456`.

### Full local run

#### 1. Start the database

```bash
docker run -d --name athenasec-db -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=athenasec -p 5432:5432 postgres:16
```

Or install PostgreSQL yourself and create a database called `athenasec`.

#### 2. Start the language model

```bash
ollama serve
ollama pull qwen3:4b
```

If Ollama is not running, new alerts are refused with a 503 that names the problem.

#### 3. Configure the backend

```bash
cd platform/backend
cp .env.example .env
```

On Windows use `copy .env.example .env`. Then edit `platform/backend/.env`:

- `ATHENASEC_DATABASE_URL`: with the Docker command above, keep
  `postgresql://postgres:postgres@localhost:5432/athenasec`.
- `ATHENASEC_TOTP_MASTER_KEY`: paste the output of
  `python -c "import secrets; print(secrets.token_hex(32))"`. Never change it later:
  that breaks every enrolled authenticator app.

Every other setting is explained in `.env.example`. Never commit the real `.env`.

#### 4. Install and start the backend

```bash
cd platform/backend
python3.14 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:create_app --factory --reload
```

On Windows activate with `.venv\Scripts\activate`. The API runs on http://localhost:8000.

#### 5. Create the first administrator account

In a second terminal, in `platform/backend` with the venv active:

```bash
python -m app.services.auth.web_auth create USR-001 you@example.com "Your Name" --role Administrator --approver
```

It asks for a password (14 or more characters) and prints an `otpauth://` link. In an
authenticator app (Microsoft Authenticator, Google Authenticator, Authy) choose
"enter a setup key" and use the `secret=` part of the link. Keep that link private.
Use `--role Analyst` for analyst accounts; `--approver` lets an account decide approvals.

#### 6. Start the website

```bash
cd platform/frontend
npm install
npm run dev
```

Open http://localhost:5173 and sign in with your email, password and the 6-digit code
from your authenticator app. In development, Vite forwards every `/api` request to the
backend on port 8000.

On Windows PowerShell, use `npm.cmd` instead of `npm` if you see "running scripts is disabled".

### Running the tests

```bash
cd platform/backend
python -m pytest -q
```

```bash
cd platform/frontend
npm run lint
npm run build
```

`npm run build` also type-checks the frontend.

### Running with Docker

The backend and PostgreSQL can run together in Docker. Set `ATHENASEC_PG_PASSWORD`,
`ATHENASEC_WAZUH_INGEST_KEY` and `ATHENASEC_TOTP_MASTER_KEY` in `platform/backend/.env`, then:

```bash
cd platform/backend
docker compose up -d --build
```

The database lives in the `athenasec-pgdata` volume. Cortex stays off in this setup, so no
action is executed.

### Connecting Wazuh, MISP and Cortex

Production installs, Wazuh alert forwarding, the Wazuh indexer, MISP, Cortex and the
automatic account lock are covered step by step in
[platform/SERVER_RUNBOOK.md](platform/SERVER_RUNBOOK.md) and
[platform/infrastructure/README.md](platform/infrastructure/README.md).

### Troubleshooting

| Problem | Fix |
| --- | --- |
| Login page says demo mode | The backend is not running or not reachable on port 8000. |
| `alembic upgrade head` cannot connect | Check `ATHENASEC_DATABASE_URL` and that PostgreSQL is running. |
| New alerts answer 503 | Start Ollama and run `ollama pull qwen3:4b`. |
| Six-digit code rejected | Set the phone's clock to automatic. Codes depend on the time. |
| Backend stops at startup about account lock | Set all of `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD` and `ATHENASEC_ACCOUNT_LOCK_SIGNING_KEY_FILE`, or none of them. |

---

## Part 2: User guide

AthenaSec has two roles. **Analysts** work the alert queue and handle incidents.
**Administrators** set what the agent may do and manage accounts and services.
Each role sees its own menu on the left.

### Signing in

1. Open the website and enter your email and password.
2. Enter the 6-digit code from your authenticator app.
3. If an administrator created your account or reset your password, choose a new
   password before the console opens.
4. If an administrator reset your two-factor sign-in, scan the new QR code with your
   authenticator app.

To sign out, open the account menu at the top right and choose **Logout**.

### How an alert becomes a response

1. Wazuh raises an alert on a monitored machine and forwards it to AthenaSec.
2. The agent groups related alerts into an incident, checks threat intelligence in MISP,
   analyses the evidence with the language model and scores the risk.
3. It proposes response actions and checks each one against the administrator's
   response policy.
4. Safe actions (collect logs, open a ticket) may run on their own. Risky actions
   (block an IP, isolate a host, lock an account) wait for a person to approve them.
5. Cortex carries out approved actions. AthenaSec then checks that each action worked,
   and undoes time-limited blocks when they expire.

### Analyst

| Page | What you do there |
| --- | --- |
| Dashboard | See open alerts, active incidents and pending approvals at a glance. |
| Alerts | Read each alert with the agent's analysis, risk score and evidence. Use **Assign to me** to take an alert, and close or reopen it. |
| Case Management | Follow an incident from start to finish. Assign it, tick off recommended actions as you complete them, and close it when resolved. Actions waiting for approval cannot be ticked. |
| Incident Response | See every action AthenaSec carried out, who approved it, the result, the verification and any rollback. |
| Approvals | Approve or reject actions the agent wants to take. Each request shows the exact action, target, duration and reason. Decide before the time limit runs out. You only see requests your role may decide. |

Typical analyst workflow:

1. Open **Alerts** and assign a new alert to yourself.
2. Read the agent's analysis and the evidence it cites.
3. Open the related case in **Case Management** and work through the recommended actions.
4. If the agent proposed a block or isolation, decide on it in **Approvals**.
5. Confirm the outcome in **Incident Response**, then close the case.

### Administrator

| Page | What you do there |
| --- | --- |
| Dashboard | Overview of the system, the agent and the services. |
| Configuration | System values, such as how many minutes of alerts are grouped into one incident. |
| Response Policies | Decide which actions the agent may use. Tier 1 actions may run automatically. Tier 2 actions always need approval, within limits you set (longest duration, time to decide, who approves, minimum risk). Tier 3 actions, such as deleting logs or permanent blocks, are always forbidden. Protected targets are never blocked or isolated. Every save is a new version. |
| Approvals | Decide requests that need a lead or administrator. |
| User Management | Create, edit, suspend, reactivate or delete accounts; reset a password or two-factor sign-in. New accounts and resets show one-time sign-in details: pass them to the user privately. You cannot suspend or demote your own account, and one active administrator is always kept. |
| Audit Logs | The tamper-evident record of everything the agent and every operator did. |
| Service Panel | Check that the backend, database, language model, Wazuh, MISP and Cortex are up. Use **Refresh** to check again. |

### Settings and profile (both roles)

- **Settings**: personal preferences, saved to your account.
- **Profile**: your details, change password, and your own sign-in activity.

### Good to know

- If the website cannot save a change, it puts the old value back and shows the reason at
  the bottom right.
- Every change you make is recorded in the audit trail under your name.
- If you lose your phone, ask an administrator to reset your two-factor sign-in.

---

## More documentation

| Topic | File |
| --- | --- |
| Backend internals, API routes, action policy | [platform/backend/README.md](platform/backend/README.md) |
| Frontend structure, live and demo mode | [platform/frontend/README.md](platform/frontend/README.md) |
| Server install and operations | [platform/SERVER_RUNBOOK.md](platform/SERVER_RUNBOOK.md) |
| VM services (MISP, Cortex, Ollama) | [platform/infrastructure/README.md](platform/infrastructure/README.md) |
| Design notes and contracts | [documents/README.md](documents/README.md) |
