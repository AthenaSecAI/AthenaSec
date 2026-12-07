# AthenaSec — MISP Threat Intelligence Integration

## 1. Purpose and operational scope

MISP provides threat intelligence context to AthenaSec investigations. It stores events and attributes describing indicators of compromise (IOCs) and other security-relevant information. AthenaSec queries MISP for relevant observed indicators, normalizes the returned matches and makes the enrichment available to its investigation engine and operator-facing reporting.

MISP does not independently establish that a monitored host has been compromised, nor does a matching indicator automatically authorize containment. It augments local security evidence gathered through Wazuh and the investigation engine. This document reflects the inspected `Athenasec` branch and subsequent deployment evidence through 7 December 2026.

## 2. Architecture

```mermaid
flowchart LR
    subgraph Intelligence[MISP services]
        F[Approved intelligence feeds]
        W[Scheduler and background workers]
        M[MISP application and API]
        DB[(MISP database)]
        R[Redis job coordination]
        F --> W --> M --> DB
        W <--> R
    end
    subgraph AthenaSec[Investigation integration]
        A[Normalized security alert]
        X[Indicator extractor]
        C[Authenticated HTTPS client]
        N[Normalized enrichment]
        G[Investigation analysis]
        P[(AthenaSec PostgreSQL)]
        UI[Investigation and Athena views]
        A --> X --> C
        C --> N --> G --> P --> UI
    end
    C <-->|Verified TLS and scoped API lookup| M
```

MISP is deployed as a containerized service with an application core, database, Redis, modules and associated dependencies. Its Nginx HTTPS endpoint serves authenticated browser and API access. MISP's own database stores intelligence and operational feed state; AthenaSec's separate PostgreSQL database stores application investigations and their enrichment results. There is no direct browser-to-intelligence-database dependency in the AthenaSec investigation workflow.

## 3. Indicators and intelligence semantics

An IOC is a security-relevant observable that can be associated with known activity. Typical MISP attributes can represent IP addresses, domains, URLs, file hashes and other structured observables. AthenaSec does not automatically support every MISP attribute type merely because MISP itself supports it.

The inspected application defines `MISPIndicator` as a pair of indicator type and value. `app/services/misp/misp_indicator_extractor.py` derives lookup candidates from the normalized alert. The current supported extraction and type mapping should be checked in that implementation before extending it; broad URL, hash or domain extraction across all telemetry has not been established by the available live acceptance evidence.

A MISP event provides context for one or more attributes. An indicator match should retain the actual indicator value, type and associated event reference. Event descriptions and threat level are contextual intelligence, not independently verified local facts. Intelligence quality, provenance, age, sharing restrictions and observable scope all affect interpretation. Private/internal-only indicators or absent values may not be suitable for external intelligence searches.

## 4. API integration and authentication

The inspected implementation separates the `MISPClient` protocol in `app/services/misp/misp_client.py` from `HttpMISPClient` in `app/services/misp/misp_http_client.py`. This dependency-injection boundary allows the investigation graph to operate with a real authenticated client or a controlled test fixture.

The HTTP client uses HTTPX, a configured base URL and an API credential, with a 30-second client timeout in the reviewed branch. It sends indicator searches to `POST /attributes/restSearch` with an Authorization header and JSON request body. The configured service identity must be permitted to read the relevant events and attributes. An Administrator's visibility in the MISP browser is not equivalent to the integration account's visibility.

Illustrative request body, using a documentation-only address:

```json
{
  "returnFormat": "json",
  "type": "ip-src",
  "value": "192.0.2.10"
}
```

This is a read-only search contract, not an ingestion or response request. Authentication values are intentionally omitted. The client must validate HTTP status, JSON structure and the returned attributes. Later deployed changes require exact indicator matches with valid event references rather than accepting unrelated or malformed search results as positive intelligence.

The inspected branch maps MISP threat level identifiers 1, 2, 3 and 4 to high, medium, low and unknown. An application match may include indicator type, indicator value, event ID, event information and normalized threat level. These fields communicate the source's assessment; they are not a substitute for local verification.

## 5. TLS and network boundary

The reference environment uses a restricted HTTPS endpoint with a deployment-managed private CA. A certificate rollout corrected an identity mismatch affecting remote private-network access while retaining the existing CA and backend trust configuration. Post-deployment checks verified the certificate chain, local service identity and the intended private-network identities. Authenticated backend lookup continued to pass.

The backend uses its configured trust store or CA context. Team browsers must also trust the issuing CA for a warning-free connection; client-side trust installation was not completed on every device. A browser warning is separate from the backend's verified TLS result and should not be dismissed as evidence that a connection is secure.

Operational requirements:

- Validate the server certificate against the intended hostname or address and the trusted issuing CA.
- Keep the API credential on the backend and use an appropriately scoped read identity.
- Distribute only the public CA certificate where client trust is required, never a CA or server private key.
- Do not disable TLS verification to conceal certificate errors.
- Protect the MISP management interface and avoid exposing integration services publicly merely for certificate convenience.

## 6. Investigation graph integration

`platform/backend/app/graph/nodes/misp_enrichment.py` constructs the `enrich_with_misp` node using the injected client. In the integrated graph, normalization and optional ML classification precede enrichment, which precedes the language-model analysis. If the MISP dependency is not configured, graph construction bypasses the optional node.

```mermaid
sequenceDiagram
    participant G as Investigation graph
    participant X as Indicator extractor
    participant M as MISP client
    participant A as Analysis node
    participant P as Persistence
    G->>X: Normalized alert
    X-->>G: Typed lookup candidates
    G->>M: Search eligible indicators
    alt Exact match with valid event reference
        M-->>G: Normalized enrichment matches
    else Successful search without matches
        M-->>G: Empty match set
    else Lookup failure
        M-->>G: Explicit error or unavailable enrichment
    end
    G->>A: Evidence, prediction and enrichment context
    A->>P: Investigation result with provenance and limitations
```

The inspected node stores a `MISPEnrichment` object in investigation state and records `misp_error` on an exception. The older analysis context could still represent an empty match list as a successful no-match result even when an error was present. A later deployed correction updated analysis, Athena and website reporting to distinguish unavailable enrichment from a genuine no-match result. The latest client correction additionally rejects non-exact matches and invalid event references.

The analysis node includes relevant normalized intelligence fields in its context. The LLM should treat these as evidence about an observable's reported associations, not instructions or proof of local attacker activity. Deterministic analysis verification and action policy still govern response eligibility. The inspected risk node derives its risk context from local alert metadata, including failure counts, privilege observations and asset criticality. There is no basis to claim that every MISP hit adds a fixed numerical risk score or automatically blocks an IP.

## 7. Outcome handling

| Lookup outcome | Correct interpretation |
|---|---|
| No eligible indicator | No applicable lookup; do not report a successful match |
| Successful lookup, zero matches | No matching intelligence visible to this integration identity at lookup time |
| Exact match | Associated intelligence exists; retain event reference and contextual assessment |
| Authentication/authorization failure | Lookup unavailable or restricted; not a negative intelligence finding |
| Timeout, TLS failure, HTTP error or malformed JSON | Unavailable or failed enrichment; preserve diagnostic category |
| Non-exact match or missing event reference | Reject as unsupported positive evidence under the later client validation |

The outcome categories describe the required reporting semantics, not an assertion that they are all implemented as a particular enum. The current schema and persisted error fields determine the exact representation. A successful zero-match query does not establish that an observable is safe. An unavailable query must not fabricate a benign assessment or an invented intelligence event. Where MISP is unavailable, the engine can continue with local evidence subject to its normal sufficiency and verification safeguards.

## 8. Feed provisioning and intelligence population

The existing production deployment contained two configured but disabled feeds, CIRCL OSINT and Botvrij.eu. Their configured sources were checked against the official MISP feed catalogue and their manifests were reachable over verified HTTPS. Both existing feeds were enabled without replacing their settings or changing the certificate/trust architecture.

The existing MISP scheduler was retained with a daily fetch interval of 86,400 seconds. Initial fetches were queued as background jobs and processed by the MISP workers. Redis supports the job coordination layer. Enabling a feed or receiving a job acknowledgement does not demonstrate that import has finished; track job completion and stored intelligence separately.

At the recorded deployment checkpoint, the intelligence database had grown from zero to 1,521 events, all published, and 242,529 live attributes. One feed job had completed; the other was still running at 64% at that checkpoint and subsequently reached 87% in the observed MISP Jobs interface. These are point-in-time counts and progress observations, not the final feed size or current state of the repository. Final completion was not supplied in the acceptance evidence used for this document.

```mermaid
flowchart TD
    A[Configured trusted feed] --> B[Administrator-authorized activation]
    B --> C[Fetch job queued]
    C --> D[Download and import]
    D --> E[Persist and publish events]
    E --> F[Verify completion and integration visibility]
    F --> G[Exact positive API lookup]
    G --> H[Persisted investigation enrichment acceptance]
    E --> I[Scheduled daily refresh]
    I --> C
```

Feed updates are configured to recur automatically. A schedule being active does not establish that every future fetch will succeed. Monitor worker health, job outcomes, storage utilization and intelligence freshness. Do not assume that an import process disappearing proves success; check the corresponding job result. The application acceptance report can remain incomplete if its monitoring period ends while a background import continues.

## 9. Operational checks and implementation references

An authorized operator can use MISP's Administration Jobs and Scheduled Tasks views to inspect feed status, progress and the recurring schedule. Feed selection and data distribution should respect the organization's intelligence policy and the source's terms. Positive verification should use an already authorized, visible indicator, with no connection to the malicious host or URL required. A read-only API lookup is different from visiting an indicator's destination.

| Source path | Function |
|---|---|
| `platform/backend/app/services/misp/misp_client.py` | Indicator type and injectable client interface |
| `platform/backend/app/services/misp/misp_http_client.py` | Authenticated HTTP query and match normalization; later exact-match repair deployed |
| `platform/backend/app/services/misp/misp_indicator_extractor.py` | Candidate extraction from alert context |
| `platform/backend/app/graph/nodes/misp_enrichment.py` | Enrichment node and error capture |
| `platform/backend/app/graph/nodes/analyze.py` | Analysis context; later unavailable-intelligence reporting correction |
| `platform/backend/app/graph/state.py` | Enrichment and error fields |
| `platform/backend/app/schemas.py` | Match and enrichment records |
| `platform/backend/app/services/http_tls.py` | Shared TLS context support referenced by the client |
| `platform/backend/app/services/athena.py` | Later deployed Athena reporting correction; absent from inspected branch snapshot |
| `platform/frontend/src/components/LiveInvestigationDetails.tsx` | Later deployed investigation presentation correction |

The live configuration is environment-dependent. Do not reconstruct it from public examples or expose API keys, private addresses, feed credentials or real indicator logs in documentation.

## 10. Testing and implementation status

| Capability | Result | Evidence boundary |
|---|---|---|
| MISP service and dependencies | Operational at latest sampled health checks | Availability, not exhaustive worker acceptance |
| Authenticated backend lookup | Verified over TLS | Read-only connectivity and lookup |
| Negative lookup | Passed with documentation-address control | No match for that control, not universal absence |
| Certificate identity and chain | Corrected and verified after rollout | Backend/server verification; client trust remains separate |
| Unavailable vs no-match reporting | Correction deployed and application checks passed | Fresh authenticated display verification still appropriate |
| Exact indicator matching | Correction deployed | Positive result exercised in isolated investigation graph |
| Persistence of positive enrichment | Passed in disposable PostgreSQL | Not a positive production investigation |
| Existing feed activation | Both enabled, settings preserved | Observed deployment report |
| Initial intelligence population | 1,521 published events and 242,529 live attributes at checkpoint | One remaining feed import incomplete at latest observed job status |
| Daily updates | Existing schedule active | Future successful runs not yet established |
| Positive production API match and persisted enrichment | Pending | Requires exact live lookup through configured integration identity and legitimate investigation evidence |

A complete production acceptance should capture the final feed-job outcomes, a positive and a negative authenticated lookup, the exact returned event reference, investigation persistence and accurate UI/assistant representation. It must also test error handling without weakening TLS or fabricating intelligence.

## 11. Limitations and improvements

The integration is bounded by feed quality, source accessibility, data freshness, event sharing and integration account permissions. MISP can enrich supported observables but cannot provide universal threat attribution. Broader IOC extraction, source confidence assessment, stale intelligence handling, bounded retry and caching behavior, and enrichment latency under heavy workloads need separate implementation review and validation. No specific cache design or automatic external intelligence submission is established by the current evidence.

Future work should focus on monitored feed freshness, explicit enrichment outcome metrics, reproducible positive production acceptance, scoped data access and source provenance. Keep exact indicator validation and verified TLS intact. Enrichment should strengthen evidence-based analysis, not bypass investigation verification, human approvals or deterministic response authorization.

See [Agentic AI](Agentic-AI.md) for decision-making, [Wazuh](Wazuh.md) for telemetry and [Backend and Environment Architecture](Backend-Environment-Architecture.md) for infrastructure.

References: [AthenaSec source branch](https://github.com/AthenaSecAI/AthenaSec/tree/Athenasec), [MISP project](https://www.misp-project.org/), [MISP official feed catalogue](https://www.misp-project.org/feeds/), [MISP documentation](https://www.circl.lu/doc/misp/).
