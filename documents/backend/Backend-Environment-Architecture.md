# AthenaSec — Backend and Environment Architecture

## 1. Purpose and deployment baseline

AthenaSec is an integrated security operations platform that connects security telemetry, evidence-grounded investigation, threat intelligence, deterministic response authorization and independently verified containment. It combines SIEM and SOAR capabilities with a local agentic AI investigation engine. Its design separates detection, reasoning, authorization, execution and verification rather than treating a model recommendation as an executable instruction.

This document describes the integrated deployment demonstrated through 7 December 2026. The reference environment is Ubuntu 24.04 LTS with native systemd-managed services and Docker-managed integration dependencies. The `Athenasec` branch contains the application foundation; subsequent deployed fixes are identified where relevant. Deployment verification is scoped to the tested environment, not a certification of every installation or response capability.

## 2. Architecture

```mermaid
flowchart LR
    subgraph Sources[Monitored systems]
        E[Endpoint agents]
        H[Manager-local telemetry]
    end
    subgraph Detection[SIEM]
        W[Wazuh Manager]
        I[Wazuh Indexer]
        F[Alert delivery bridge]
    end
    subgraph App[AthenaSec application]
        A[FastAPI ingress and APIs]
        Q[Durable admission and scheduling]
        G[Investigation graph]
        P[Risk and action policy]
        R[Response orchestration]
        V[Verification and recovery]
        C[Athena assistant]
    end
    subgraph Dependencies[Integration services]
        M[MISP]
        O[Ollama]
        X[Cortex]
        D[(PostgreSQL)]
    end
    U[React administrator and analyst UI]
    T[Authorized enforcement target]
    E --> W
    H --> W
    W --> I
    W --> F --> A --> Q --> G
    G --> I
    G --> M
    G --> O
    G --> P --> R --> X --> T
    T --> V
    V --> X
    U <-->|Authenticated API| A
    A --> C --> O
    C --> D
    Q --> D
    G --> D
    P --> D
    R --> D
    V --> D
```

| Component | Responsibility | Authority boundary |
|---|---|---|
| Wazuh | Collection, decoding, rule-based detection, indexed evidence | Observes; does not authorize AthenaSec responses |
| FastAPI | Ingestion, authentication, orchestration, API contracts | Validates inputs and enforces application permissions |
| ML classifier | Classification and confidence | Advisory prediction, not proof of compromise |
| LangGraph and Ollama | Bounded evidence-guided reasoning and recommendations | No unrestricted execution authority |
| MISP | Indicator enrichment | Contextual evidence, not automatic authorization |
| Policy engine | Risk, scope, action eligibility and approval | Deterministic authorization |
| Cortex | Authorized analyzer/responder jobs | Restricted to approved target and operation |
| Verification and recovery | Independent observation, timed restoration and reconciliation | Confirms actual state rather than trusting job success |
| PostgreSQL | Durable application state and history | Authoritative record of workflow decisions and evidence |
| React UI | Analyst and administrator interaction | Uses backend APIs, not integration credentials |

The architecture avoids a direct browser-to-database or browser-to-responder path. It also avoids making an external case-management system a prerequisite: cases and investigations are managed by AthenaSec itself.

## 3. Engineering decisions

- **API-centered application:** FastAPI provides typed request validation, explicit routes and machine-readable OpenAPI contracts. Pydantic schemas constrain records and model outputs. The UI and ingestion clients share backend-defined contracts.
- **Native persistent application database:** PostgreSQL provides durable records, transactional coordination and concurrency control. Integration databases remain independent; the Cortex search backend and MISP database are not substitutes for AthenaSec persistence.
- **Mixed deployment:** Native services can integrate directly with host telemetry, firewall and system recovery. Containers isolate integration application dependencies and simplify their lifecycle. This is a deliberate mixed architecture, not a claim that the entire system runs inside Docker.
- **Local inference:** Ollama keeps the configured language model within the deployment boundary. This avoids making a remote LLM API a mandatory dependency, but model latency and memory use must be managed locally.
- **Explicit action lifecycle:** Policy authorization, dispatch, execution, independent verification and restoration are separate records. This prevents an accepted job or an AI recommendation from being mislabeled as containment.
- **Durable asynchronous ingestion:** Receipt persistence and controlled scheduling reduce coupling between the alert producer and expensive model inference. Critical activity should not have to wait behind an entire historical backlog.

## 4. Source and installed directory organization

```text
/opt/athenasec/
├── platform/
│   ├── backend/
│   │   ├── app/
│   │   │   ├── main.py
│   │   │   ├── schemas.py
│   │   │   ├── llm.py
│   │   │   ├── graph/
│   │   │   ├── ml/
│   │   │   ├── services/
│   │   │   └── tools/
│   │   ├── integrations/
│   │   ├── tests/
│   │   └── requirements.txt
│   ├── frontend/
│   │   ├── src/
│   │   ├── public/
│   │   ├── package.json
│   │   └── dist/              # generated build
│   └── infrastructure/
└── scripts/
```

The Python virtual environment and deployment configuration are installed runtime assets, not public documentation or source artifacts. Infrastructure service definitions and installer assets have been maintained under `platform/infrastructure/athenasec-services/` and `platform/infrastructure/installer/`. Exact packaging and installed units should be checked for the selected release. The deployment separates development candidates, installed code, persistent state and protected backups. Application publication must not overwrite the installed configuration or databases.

### Backend organization

| Source area (relative to `platform/backend/`) | Responsibility |
|---|---|
| `app/main.py` | FastAPI composition, route handlers, integration wiring, runtime gates and orchestration |
| `app/schemas.py` | Validated alert, investigation, policy, response and API records |
| `app/graph/graph.py`, `app/graph/state.py` | Graph construction and typed investigation state |
| `app/graph/nodes/` | Normalization, enrichment, reasoning, evidence, risk and response planning |
| `app/ml/`, `app/llm.py` | Classifier runtime, feature extraction and structured local-model calls |
| `app/tools/` | Wazuh parsing and evidence provider interfaces |
| `app/services/investigations/` | Incident correlation, evidence lifecycle and investigation services |
| `app/services/policy/` | Action catalogue, policy publication, authorization and target constraints |
| `app/services/cortex/` | Response integration, enrolled operation authorization and reconciliation |
| `app/services/containment/` | Durable containment expiry and restoration |
| `app/services/storage/incident_response_store/` | Persistent incident-response storage implementations |
| `app/services/audit/`, `app/services/health/` | Audit and health reporting |
| `app/chat/service.py`, `app/services/athena.py` | Assistant-related paths observed in later deployed revisions; not present in the inspected branch snapshot |

## 5. API and browser integration

The backend is a Python ASGI application served by Uvicorn. The inspected dependency manifest includes FastAPI, Pydantic, psycopg, SQLAlchemy, Alembic, LangGraph, LangChain-Ollama, HTTPX and ML libraries. These dependencies are version-pinned in `requirements.txt`; the installed environment should be checked before upgrading them.

Representative registered routes:

| Method and route | Purpose |
|---|---|
| `POST /api/v1/integrations/wazuh/alerts` | Authenticated original Wazuh alert submission |
| `GET /api/v1/auth/me` | Current authenticated user |
| `GET /api/v1/dashboard/summary` | Dashboard aggregation |
| `GET /api/v1/cases` | Case records |
| `GET /api/v1/responses` | Response history |
| `GET /api/v1/responses/enrolled` | Enrolled-operation history in deployed releases |
| `GET /api/v1/policies/actions` | Current action policy |
| `GET /api/v1/policies/actions/versions` | Restricted policy history |
| `GET /api/v1/runtime/status` | Runtime control and execution eligibility |
| `PUT /api/v1/runtime/control` | Authorized operator runtime updates |
| `PUT /api/v1/runtime/control/mode` | Browser-authorized mode transition |
| `POST /api/v1/runtime/control/stop` | Emergency execution stop |
| `GET /api/v1/runtime/control/history` | Runtime control history |
| `GET /health` | Application health |

The running OpenAPI document is the authoritative route and request-schema inventory for a specific installation. Integration credentials belong on the service side. Browser session authorization and CSRF checks apply to browser mutations; operator and ingestion endpoints use their own authenticated service contracts. A route being registered does not imply that anonymous access is allowed.

The frontend uses React, TypeScript, React Router and Vite. The branch manifest declares React 19, TypeScript 6 and Vite 8; exact resolved package versions are controlled by the lockfile and installation. `src/api/apiTypes.ts` represents API data, and `src/api/adapters.ts` maps records into view models. `src/components/LiveDataProvider.tsx` and related contexts supply live data to pages. The production build is generated with the declared `npm run build` (`tsc -b && vite build`) and served by the web service. Build success alone does not prove that the served assets are the updated build; compare installed and served assets during acceptance.

Analysts work with alerts, investigations, cases and response results; administrators manage policies, users, runtime controls and system configuration. Shared components must retain the same distinctions as the API, including missing evidence, withheld dispatch and unknown enforcement. Notification settings can be saved, but actual email/in-app delivery was not connected in the observed configuration UI.

## 6. End-to-end incident lifecycle

```mermaid
sequenceDiagram
    participant W as Wazuh
    participant A as AthenaSec API
    participant D as PostgreSQL
    participant G as Investigation engine
    participant P as Policy and approvals
    participant C as Cortex
    participant V as Independent verifier
    W->>A: Authenticated alert
    A->>D: Durable receipt
    A-->>W: Acknowledgement
    A->>G: Schedule eligible investigation
    G->>G: Classify, enrich, retrieve and verify evidence
    G->>D: Persist investigation and proposal
    G->>P: Evaluate action risk and scope
    alt Approval required
        P->>D: Save approval request
        Note over P: Authorized decision and revalidation
    else Automatic authorization
        P->>D: Save authorization
    end
    opt Authorization and runtime gates satisfied
        P->>C: Dispatch bounded operation
        C-->>P: Job outcome
        P->>V: Request independent observation
        V->>D: Enforcement result
        P->>D: Timed recovery obligation where applicable
        Note over V,D: Recovery worker later verifies restoration
    end
```

A Wazuh delivery is accepted only through the integration contract; a receipt records delivery identity and processing state. The parser derives normalized metadata. Correlation groups related events without losing distinct alert identities. The graph obtains evidence, classifies, enriches where applicable and verifies its conclusions. Incident risk is separate from action risk. A proposed operation must satisfy the current policy, target protection and runtime controls before dispatch. A verified action is associated with its incident, proposal, policy decision and approval where required.

A denied, expired, suppressed or withheld action remains a legitimate outcome of the workflow. A new investigation revision can reconsider the situation, but the scheduler must prevent duplicate operations, stale evidence and overlapping containment. A successful prior action is not permission to replay it.

## 7. PostgreSQL and durable records

The reference installation uses native PostgreSQL for application state; a Docker PostgreSQL instance also existed for separate purposes and must not be mistaken for the active production database. SQL migrations use Alembic. Revision `0020` was confirmed during the December 7 assessment; later application releases in that session did not require schema changes. Development storage alternatives do not certify production durability.

| Record family | Representative tables | Purpose |
|---|---|---|
| Ingestion | `wazuh_delivery_receipts` | Original event, receive/attempt/completion state, duplicate accounting and recovery |
| Incidents | `incidents`, `incident_alerts`, `incident_correlation_profiles` | Incident identity and related alert associations |
| Investigations | `incident_investigations` | Investigation revisions and persisted state |
| Authorization | `proposed_actions`, `incident_policy_decisions`, `approval_requests`, `action_policy_versions` | Exact proposal, authorization and versioned policy |
| Execution | `response_actions`, `cortex_dispatches`, `action_verifications`, `action_rollbacks` | Distinct execution and independent observation records |
| Enrolled responses | `enrolled_endpoint_runs` | Separate enrolled lifecycle and reconciliation state |
| Recovery | `containment_expiries` | Durable timed restoration obligations |
| Runtime | `runtime_control_state`, `runtime_control_changes` | Current runtime authority and change history |
| Audit | `audit_records`, `incident_audit_events`, `operator_audit_events` | Security and operator activity |

Several records store typed application payloads alongside indexed identity/status columns. Logical links should be followed by exact IDs; a missing historical reference must remain explicitly unavailable rather than be replaced by an unrelated record. Legacy policy and response records can coexist with structured action records; use the relevant lifecycle rather than treating one table as exhaustive.

```mermaid
erDiagram
    INCIDENT ||--o{ INCIDENT_ALERT : groups
    INCIDENT ||--o{ INVESTIGATION : has_revisions
    INVESTIGATION ||--o{ PROPOSED_ACTION : proposes
    PROPOSED_ACTION ||--o{ POLICY_DECISION : evaluated_by
    PROPOSED_ACTION ||--o{ APPROVAL : may_require
    PROPOSED_ACTION ||--o{ RESPONSE_ACTION : may_dispatch
    RESPONSE_ACTION ||--o{ VERIFICATION : observed_by
    RESPONSE_ACTION ||--o{ EXPIRY : may_require
```

The diagram shows logical associations, not a complete database DDL or a guarantee that every relationship is enforced by a database foreign key. Durable receipts and target coordination make retry and recovery possible without making a second mutation the default response to uncertainty.

## 8. Production services and communication boundaries

| Service | Typical observed or standard port | Boundary |
|---|---:|---|
| AthenaSec FastAPI | 8010 | Loopback application API in reference deployment |
| AthenaSec web | 5180 | Restricted team/management network in reference deployment |
| PostgreSQL | 5432 | Local database service; not public browser access |
| Ollama | 11434 | Local model API (standard default) |
| Cortex HTTPS proxy | 9444 | Authenticated restricted integration endpoint |
| Cortex application | 9001 | Internal application service |
| MISP HTTPS | 9445 | Restricted authenticated service |
| Elasticsearch / Wazuh Indexer | 9200 | Search APIs in their respective network namespaces |
| Elasticsearch cluster transport | 9300 | Internal cluster communication (standard) |
| Wazuh agent traffic / enrollment | 1514 / 1515 | Standard Wazuh service defaults |
| Wazuh management API | 55000 | Standard Wazuh API default |

Ports are deployment-dependent. Identical internal port numbers can coexist in separate Docker network namespaces. This table does not recommend publishing these ports to the internet. A separate agent API may be installed on port 8000; it is not the main FastAPI application on 8010. Private addresses, network inventories and credential values are intentionally omitted.

Native services include `athenasec-backend`, `athenasec-web`, `athenasec-wazuh-forwarder`, `athenasec-host-firewall`, `athenasec-containment-expiry`, Wazuh Manager/Indexer/Dashboard, Filebeat and Ollama. Endpoint receiver and recovery timer units support enrolled operations. Containerized services include Cortex, its Nginx proxy and Elasticsearch; MISP core, database, Redis, modules and related dependencies. Container and service availability are separate from successful authenticated integration or response execution.

Read-only examples for a locally authorized operator:

```bash
curl --fail --silent --show-error --max-time 10 http://127.0.0.1:8010/health
curl --fail --silent --show-error --max-time 10 http://127.0.0.1:8010/api/v1/runtime/status
systemctl is-active athenasec-backend athenasec-web
sudo docker ps --format 'table {{.Names}}\t{{.Status}}'
```

Use the authenticated interface for protected operations. Do not print environment files, process secrets, full container inspection output or unredacted production data in public reports.

## 9. Security and operational safeguards

Authentication, MFA flows, session persistence and role-based authorization are part of the application. Sampled unauthenticated protected routes returned HTTP 401. Authenticated checks demonstrated an Analyst denial (403) and Administrator success (200) for policy history; an Analyst restoration request was also denied. These are specific checks, not exhaustive MFA/RBAC acceptance.

The execution authority is layered:

1. Verified and fresh evidence must establish an eligible operation.
2. Published action policy determines permitted operations, scope, risk/duration bounds and approval requirements.
3. Administrator-managed Never Block entries and independent technical safeguards protect infrastructure and management paths.
4. Runtime controls determine whether dispatch is possible. SHADOW prevents execution even when policy says `AUTO_ALLOWED`; the operator execution flag can independently stop dispatch.
5. The executor and endpoint receiver validate target identity, grants and operation scope. Enrolled mutations must not use a broad service credential as unrestricted authority.
6. Execution and restoration require independent evidence; a job success or transport acknowledgement cannot substitute for a verified state change.

Runtime mode transitions are persisted and audited. The tested operator interface requires stepwise transitions between SHADOW, SUPERVISED and AUTONOMOUS. Enabling autonomous execution does not remove action-specific approval requirements. Higher-impact account locking remains Administrator-approved. The emergency stop must not invalidate legitimate recovery obligations already established by the system.

Auditing records decisions, actor attribution, execution and restoration. Operator audit uses append-only protections and hash-link fields. Sampled link continuity passed, but this is not a claim that database records are tamper-proof against every privileged actor.

## 10. Deployment, recovery and observability

Installation design targets a supported Ubuntu host, preflight validation, restrictive secret provisioning, dependency readiness, migration compatibility and explicit runtime activation. Existing deployment and commissioning used selective, reviewed changes with protected backups; a fully unattended fresh-host install has not been comprehensively certified. Deployments should preserve users, policy versions, evidence, credentials, recovery obligations and already functioning service configuration.

A typical release performs manifest validation, drift detection, backups, targeted file application, necessary migrations, a controlled restart of affected units and production health verification. A failed file update can be reverted from reviewed backups; a database migration requires its own compatibility and recovery plan rather than an indiscriminate restore. The latest December 7 releases updated application files, retained PostgreSQL state, repaired MISP TLS and enabled existing intelligence feeds without recreating containers.

Containment uses persistent expiry obligations and independent verification. The worker must distinguish an operation that never executed from one whose result is unknown. Recovery is coordinated to avoid concurrent duplicate mutation, and restart handling must preserve scheduled restoration. Enrolled actions have a separate receipt and recovery lifecycle; an expired account can be rejected before execution. A later correction introduced pre-dispatch eligibility checking and isolated receipt-transport failures during reconciliation.

The Service Panel displays live health/host metrics, including resource information and integration status. A healthy application process cannot certify every responder, feed, model or endpoint. Monitor queue age, receipt completion, verification failures, expiry obligations, external dependency availability, model latency and resource pressure separately.

## 11. Validation and architectural limitations

| Check | Demonstrated result | Boundary |
|---|---|---|
| Database and service recovery | Native database at revision 0020; controlled backend restart and post-deployment health checks passed | No universal reboot/disaster-recovery certification |
| Native IPv4 containment | Automatic five-minute containment, separate Cortex verification, scheduled removal and reconnection demonstrated | Scoped authorized target; not general isolation or IPv6 certification |
| Runtime authorization | SHADOW held an otherwise auto-authorized action; transition to authorized autonomous mode succeeded | Runtime readiness is not fresh enforcement acceptance |
| Account response | Historical approved account lock and manual restoration demonstrated; later action unresolved | Fresh account locking and automatic expiry need acceptance |
| MISP | Verified remote TLS, authenticated lookup, enabled feeds and imported intelligence | Positive live persisted investigation enrichment pending at latest evidence |
| UI | Build and protected-route checks passed; sampled authenticated operations worked | Complete role/MFA walkthrough pending |
| Workload | Controlled replay of up to 10,000 events preserved inputs; API p95 42.8 ms and sampled critical admission about 1.03 s | Disposable database and simulated AI/dispatch, not production throughput SLA |

Key challenges and implemented mitigations include repeated alert delivery (durable identities and correlation), inference backlog (bounded scheduling and critical work prioritization), provenance gaps (native journal evidence and narrowly scoped forwarding), misleading response display (exact lifecycle linkage), and MISP certificate mismatch (CA-preserving certificate rollout). Historical receipt uncertainty and journal rotation reliability are not resolved merely by these changes.

Scalability considerations include separating inference from API workers, sizing PostgreSQL and indexer resources, preserving target-level coordination during horizontal scaling, tracking queue latency and evidence budgets, adding repeatable load tests with real dependency latency, and developing tested backup/restore and fresh-install procedures. High availability, multi-tenant isolation, comprehensive endpoint fleet coverage and formal performance guarantees are not established by the single-host deployment.

## 12. Related documentation and references

- [Agentic AI](Agentic-AI.md) — graph and decision-making internals.
- [Athena AI](Athena-AI.md) — operator-facing assistant.
- [Wazuh](Wazuh.md) — collection and delivery.
- [MISP](MISP.md) — threat intelligence.
- [Repository branch](https://github.com/AthenaSecAI/AthenaSec/tree/Athenasec), [FastAPI](https://fastapi.tiangolo.com/), [PostgreSQL](https://www.postgresql.org/docs/), [Alembic](https://alembic.sqlalchemy.org/), [React](https://react.dev/), [Vite](https://vite.dev/).

Implementation status refers to the reviewed branch and recorded deployment observations through 7 December 2026. Later deployed assistant, forwarder, authorization and enrichment changes may not yet be represented in the branch; fresh live acceptance is required after subsequent release changes.
