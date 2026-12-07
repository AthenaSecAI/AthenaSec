# AthenaSec — Cortex integration

**Configuration, implementation and response assurance**  
CSIT321 Capstone | 7 December 2026 | Reviewed branch: `Athenasec`

## 1. Scope and reading guide

This document describes the Cortex response integration in AthenaSec, the CSIT321 autonomous security operations centre (SOC) capstone. It is intended as a maintainable repository contribution: a technical reference for developers, deployment operators and reviewers, rather than a claim of individual ownership of existing team code.

The source review used the `Athenasec` branch of `AthenaSecAI/AthenaSec` on 7 December 2026. Selected backend modules and tests were retrieved directly from GitHub. The deployment conventions and historical test results are drawn from the project’s recorded engineering work. The current live server, effective secret values and responder catalogue were not inspected for this document.

### Evidence notation
**Source-reviewed:** behavior directly observed in retrieved code. **Project record:** previously reported implementation or test evidence, not rerun here. **Example:** sanitized configuration, condensed excerpt or procedure for documentation; not a live configuration dump. All example IP addresses use documentation ranges. No credentials are included.

## 2. Architecture and security boundary

Cortex is the response execution component, not the system that decides whether a security incident is malicious. AthenaSec separates detection, evidence interpretation, policy and endpoint changes to prevent an AI-generated suggestion from becoming unrestricted execution.

```text
Wazuh alert → Backend / ML classification
                      ↓
             Wazuh + MISP evidence
                      ↓
             LangGraph + Qwen investigation
                      ↓
        Incident risk → Proposed structured action
                      ↓
         Action risk + deterministic policy
                ┌─────┴─────┐
          Allowed path    Denied / case
                ↓
     Runtime guards / approval if required
                ↓
          Cortex responder → target state
                ↓
     Independent verification / rollback / expiry
                ↓
       PostgreSQL records and audit history
```

### Responsibility boundaries
| Component | Responsibility |
|---|---|
| Wazuh / MISP | Security events and enrichment; not response authorization |
| ML / LangGraph / Qwen | Classification, investigation and proposed action |
| AthenaSec backend | Authorization, validation, orchestration and persistence |
| Cortex | Execute the configured responder for the authorized target |
| PostgreSQL / React | Authoritative records / backend-mediated operator UI |

The V2 backend explicitly states that the older response executor cannot authorize Cortex actions. The supported path is the deterministic structured response runtime. The separate read-only verification stage is important because an execution receipt is not proof that the target state changed.

**Source:** `app/main.py` (749–755); `app/services/response/structured_response_runtime.py`; project architecture specification.

## 3. Deployment model and prerequisites

AthenaSec targets Ubuntu Server 24.04 LTS, Docker and Docker Compose, with the project deployment rooted at `/opt/athenasec`. Cortex is provisioned as part of the platform alongside Wazuh, MISP, PostgreSQL, Ollama and the backend. Existing installations must not be reset merely to troubleshoot the integration.

### Deployment checklist
| Item | Required condition |
|---|---|
| Cortex service | Reachable from the backend at its configured URL |
| Authentication | Dedicated API identity with required responder access |
| Responder catalogue | Block, unblock and read-only verification responders available |
| TLS | Trusted CA or certificate chain; validated service hostname |
| Backend | Structured runtime initialized with the complete configuration |
| Persistence | Database available for response, approval, audit and expiry records |
| Target safety | Protection registry and operator controls remain enabled |

### Safe, read-only environment inspection
```bash
cd /opt/athenasec
git status --short
git rev-parse --short HEAD
docker compose ls
docker ps --format 'table {{.Names}}	{{.Status}}'
```
These commands inventory the installation and do not recreate containers or change firewall rules. Compose project names and service names depend on the actual deployment; use the installer’s generated configuration, not guessed names.

### Deployment evidence and limits
Project records describe a previous Cortex API integration test through an nginx endpoint on port 9444, including job creation and completion. This is historical evidence, not a statement that the current service still uses that port or has the same proxy configuration. The exact current Compose files, proxy routes and catalogue identifiers require server-side confirmation.

When onboarding a fresh VM, validate the generated credentials and responder registration before enabling response execution. A successful container start alone is not an end-to-end acceptance test.

## 4. Backend environment configuration

The structured runtime requires a complete group of environment values when at least one structured responder identifier is configured. These values identify the Cortex service and distinguish the three operations needed for reversible IP containment.

| Variable | Purpose |
|---|---|
| `CORTEX_URL` | Base URL for the Cortex-compatible HTTP interface |
| `CORTEX_API_KEY` | Bearer credential used by the backend HTTP client |
| `CORTEX_BLOCK_IP_RESPONDER_ID` | Configured block responder identifier |
| `CORTEX_UNBLOCK_IP_RESPONDER_ID` | Configured rollback responder identifier |
| `CORTEX_VERIFY_BLOCK_IP_RESPONDER_ID` | Read-only IP state responder identifier |
| `CORTEX_CA_BUNDLE` | Optional path to the trusted CA bundle |
| `CORTEX_VERIFY_SSL` | TLS validation switch; defaults to true |
| `AUTONOMOUS_RESPONSE_ENABLED` | Emergency global execution switch |

### Sanitized example — not production values
```dotenv
CORTEX_URL=https://cortex.example.invalid
CORTEX_API_KEY=<injected-by-secure-service-configuration>
CORTEX_BLOCK_IP_RESPONDER_ID=<registered-block-id>
CORTEX_UNBLOCK_IP_RESPONDER_ID=<registered-unblock-id>
CORTEX_VERIFY_BLOCK_IP_RESPONDER_ID=<registered-verify-id>
CORTEX_CA_BUNDLE=/path/to/trusted-ca.pem
CORTEX_VERIFY_SSL=true
AUTONOMOUS_RESPONSE_ENABLED=false
```
The example intentionally leaves response execution disabled. Replace placeholders through the authorized deployment process. It is not an installation script and must not be copied over a running production environment. Secret files belong under `/etc/athenasec/secrets/` with restricted permissions; the application must receive the generated credential through its service environment.

Do not expose the API key in React, screenshots, Git history or diagnostic logs. Actual responder identifiers must be obtained from the registered catalogue rather than inferred from test fixture names.

**Source:** `app/services/cortex/cortex_config.py`; `app/services/http_tls.py`; project deployment specification.

## 5. TLS, authentication and service identity

The Cortex client uses an Authorization bearer header and a configurable TLS verification setting. Trusting the deployment CA is preferable to disabling validation, even when a service runs on the same machine. Local network traffic is still subject to misrouting and compromised processes.

### TLS helper — source excerpt, formatting condensed
```python
_FALSE = {"false", "0", "no", "off"}

def tls_verify(prefix: str) -> ssl.SSLContext | bool:
    bundle = (os.getenv(f"{prefix}_CA_BUNDLE") or "").strip()
    if bundle:
        return ssl.create_default_context(cafile=bundle)
    flag = (os.getenv(f"{prefix}_VERIFY_SSL") or "true").strip().lower()
    return flag not in _FALSE
```
This function first checks for an explicitly configured CA bundle. If one exists, it builds an SSL context using that file. Otherwise it evaluates the service-specific verification flag. For Cortex, the prefix is `CORTEX`. The default is certificate verification; false-like strings disable it.

### Secure configuration procedure
1. Confirm the backend can read the public CA certificate, without granting unnecessary access to private keys.
2. Ensure the configured service URL matches the certificate identity.
3. Register a dedicated Cortex API identity and use only the permissions required for the responder workflow.
4. Inject the secret through the installer-generated service configuration; confirm access without printing its value.
5. Validate the HTTPS connection, then test the responder contract in an approved lab.

### Operational caveats
A TLS failure should trigger certificate-chain and hostname investigation, not an automatic change to `CORTEX_VERIFY_SSL=false`. A 401 or 403 should be investigated as an authentication or authorization issue. Key rotation should be coordinated with the service configuration and a controlled reload; it must not introduce a second untracked credential.

**Source:** `app/services/http_tls.py` (18–27); `app/services/cortex/cortex_client.py`.

## 6. Structured runtime construction

The runtime factory creates a dedicated HTTP client for each responder operation. It assembles those clients into one immutable runtime bundle, keeping response execution, verification and rollback separate.

### Runtime bundle — source excerpt, formatting condensed
```python
@dataclass(frozen=True)
class StructuredCortexRuntime:
    executor: CortexStructuredActionExecutor
    verifier: CortexBlockIpStateVerifier
    rollback_executor: CortexStructuredRollbackExecutor
```
The factory reads the URL, API key and three responder identifiers. When no responder identifiers are configured, it returns `None`. When any identifier is supplied, all five core values must be present and nonblank; incomplete configuration raises `RuntimeError` naming the missing variables.

### Initialization logic — condensed source excerpt
```python
missing = [name for name, value in required.items()
           if not _configured(value)]
if missing:
    raise RuntimeError(
        "Structured Cortex configuration is incomplete. Missing: "
        + ", ".join(missing)
    )
```
The application chooses explicitly injected executor, verifier and rollback dependencies when present, otherwise the configured factory components. This enables test doubles and supports the live configuration path without giving the older executor authority.

| Dependency | Function |
|---|---|
| Block client | Submitted through the structured action executor |
| Verify client | Queries the actual block state independently |
| Unblock client | Executes the defined compensating action |

A startup failure is intentional when only part of the configuration exists. It prevents a partially configured containment service from being accepted as complete. Note that no responder IDs means the factory returns `None`, not that it has proved the remote service unreachable.

**Source:** `app/services/cortex/cortex_config.py`; `app/main.py` (749–810); `tests/test_structured_cortex_runtime.py`.

## 7. Cortex HTTP interface and error handling

`HttpCortexClient` is the transport adapter between the structured backend components and the configured Cortex-compatible service. Its default HTTPX client timeout is 30 seconds. An injected client can be used in unit tests.

### Request implementation — source excerpt, formatting condensed
```python
if action not in {"block_ip", "unblock_ip", "verify_block_ip"}:
    raise ValueError(f"Unsupported Cortex action: {action}")
response = self.http_client.post(
    f"{self.base_url}/api/responder/{self.responder_id}/run",
    headers={"Authorization": f"Bearer {self.api_key}",
             "Content-Type": "application/json"},
    json={"data": target, "dataType": "ip"},
)
```
The client strips a trailing slash from its base URL. It submits only an IP datum, with the responder ID selecting the operation. The action argument is validated against an explicit allowlist; it is not directly converted into a shell command.

### Response checks
| Condition | Client behavior |
|---|---|
| HTTP status 400 or higher | Raises `RuntimeError` with status code |
| Invalid JSON | Raises `RuntimeError` |
| Payload `success` is explicitly false | Raises `RuntimeError` with responder error |
| Other decoded payload | Returns payload to the caller |

### Important contract limitation
The retrieved adapter does not itself poll an asynchronous Cortex job or inspect a job-status endpoint. It expects the configured interface to return a usable response. HTTP acceptance, transport success and responder completion are separate concepts. The historical job-completion test should not be treated as proof that this particular adapter implements polling. Before deploying against a different Cortex interface, verify the API compatibility and completion contract.

**Source:** `app/services/cortex/cortex_client.py` (entire module); `tests/test_cortex_client.py`.

## 8. Structured action contract

The `ProposedActionRecord` carries the action identity, target, typed parameters, reversibility and justification. It represents what is being proposed, not a permission to execute. An authorization decision is linked to that precise record.

### Illustrative action — based on the repository test fixture
```json
{
  "proposed_action_id": "PACT-DOC-001",
  "incident_id": "INC-DOC-001",
  "investigation_id": "INV-DOC-001",
  "action_type": "block_ip",
  "target_type": "ip",
  "target": "203.0.113.10",
  "parameters": {"duration_minutes": 30},
  "reversible": true,
  "rollback_action_type": "unblock_ip",
  "rollback_parameters": {},
  "reason": "Contain a verified malicious source in a lab.",
  "proposed_at": "2026-12-07T12:00:00Z"
}
```
The sample uses a reserved documentation IP and synthetic record IDs; it is not a real incident. A production action should originate from the approved investigation and policy workflow. The client must not replace the approved target with an IP re-derived from raw alert metadata.

### Why the contract matters
The original alert could contain several addresses, changing metadata or ambiguous source fields. Binding execution to a structured record makes the target auditable and prevents accidental substitution during the time between proposal and execution. Requiring a duration and an explicit inverse action also makes the recovery obligation part of the proposal rather than an optional afterthought.

The `block_ip` executor shown here is deliberately narrow. Account actions and endpoint isolation must be traced through their own responder implementations and policy contracts; the presence of those actions elsewhere in the project does not imply that this IP-only executor implements them.

**Source:** `tests/test_structured_cortex_executor.py` (fixture and exact-target tests); `app/services/cortex/structured_cortex_executor.py`.

## 9. Input validation and executor dispatch

The structured executor rejects malformed requests before contacting Cortex. The validation routine ensures that the input is a single IP address rather than a network range, command or arbitrary target string. It also enforces a bounded integer containment duration.

| Field | Required constraint |
|---|---|
| `action_type` | Exactly `block_ip` |
| `target_type` | Exactly `ip` |
| `target` | Valid IP address, without leading/trailing whitespace |
| `parameters` | Exactly one key: `duration_minutes` |
| `duration_minutes` | Integer 1–1440 inclusive; boolean rejected |
| `reversible` | True |
| `rollback_action_type` | Exactly `unblock_ip` |
| `rollback_parameters` | Empty dictionary |

### Dispatch — source excerpt, formatting condensed
```python
duration_minutes = self._validate_block_ip(proposed_action)
cortex_result = self.client.run_responder(
    action="block_ip",
    target=proposed_action.target,
)
```
The `ipaddress.ip_address` standard library function validates the address. Parameter checking uses an exact set comparison, preventing extra unrecognized fields from silently changing behavior. Explicit boolean rejection is necessary because Python treats `bool` as a subclass of `int`.

### Execution receipt
The executor produces a `StructuredExecutorResult` with the message and details, including the action type, target type, original target, duration, responder ID and returned Cortex payload. If the responder omits a meaningful message, a default completion message is generated. This message alone is not treated as evidence of containment; the verification stage is separate.

The duration is retained in backend metadata but is not sent in the HTTP request shown on page 8. Durable backend expiry handling is therefore an important part of the temporary containment design.

**Source:** `app/services/cortex/structured_cortex_executor.py`, `CortexStructuredActionExecutor`.

## 10. Deterministic policy and human approval

The policy engine has three outcomes. It is independent of Cortex and of the AI model that generated the proposed response. A higher-risk incident does not automatically authorize a higher-impact action.

| Policy outcome | Runtime effect |
|---|---|
| `AUTO_ALLOWED` | Eligible for execution if runtime safeguards permit |
| `APPROVAL_REQUIRED` | Wait for valid authorization of the exact action |
| `NOT_ALLOWED` | No Cortex execution; case management handles review |

The source-reviewed `_resolve_approval` function rejects an approval ID supplied for an auto-allowed action. For approval-required actions it retrieves the record, checks incident, proposed-action and policy-decision IDs, compares the action fingerprint, and rejects expired authorization. A pending approval waits; an approved record is eligible; other states block.

### Identity and expiry checks — source excerpt, condensed
```python
if not approval_matches_action(approval, proposed_action):
    raise ValueError("Approval action fingerprint "
                     "does not match the proposed action.")
if approval.expires_at is not None and now >= approval.expires_at:
    raise ValueError("Approval authorization has expired.")
```
A user approval is not a general permission to run a new action or change its target. The approval endpoint derives the deciding operator from the authenticated principal. It records the decision in incident audit history and, where approved and the runtime is reachable, retrieves the linked proposal and policy decision before invoking `run_structured_action_runtime` with the approval ID.

The runtime performs authorization checks again rather than trusting the frontend’s representation of an approval. Denials and expired approvals are handled through the case workflow according to the project specification.

**Source:** `app/services/execution/structured_execution.py` (203–340); `app/main.py` (4329–4495).

## 11. Operating modes and emergency controls

AthenaSec separates authorization policy from operational permission. The response mode determines whether a policy-authorized action can reach the execution stage; the global kill switch and other safeguards can still prevent it.

| Mode | Source-reviewed behavior |
|---|---|
| `SHADOW` | Records decisions but does not execute Cortex actions |
| `SUPERVISED` | Permits execution only when policy and runtime controls allow it |
| `AUTONOMOUS` | Permits eligible automatic execution; required approvals remain mandatory |

The reviewed `response_mode.py` defaults missing mode values to `SUPERVISED`, strips whitespace, uppercases supplied values and rejects unsupported values. Its `evaluate_response_mode` returns false for Cortex execution in shadow mode and true for the other two modes. This is not evidence of additional mode-specific differences beyond the rest of the policy and runtime.

### Mode gate — source excerpt, formatting condensed
```python
mode_decision = evaluate_response_mode(response_mode)
if not mode_decision.cortex_execution_allowed:
    return StructuredRuntimeOutcome(outcome="shadowed")
```
`AUTONOMOUS_RESPONSE_ENABLED=false` is the deployment-level emergency switch. In `execute_structured_action`, the disabled state records a blocked response action, creates a case with reason code `kill-switch` and returns without invoking the executor. Project requirements specify that investigation, case management and auditing continue even when execution is disabled.

### Operator control guidance
Use the authenticated AthenaSec control interface to manage operational changes. Do not assume that a successful approval bypasses shadow mode, the kill switch or protected-target checks. Record the reason and change window for any controlled re-enablement, and test the safeguards with a non-production fixture before allowing real responses.

**Source:** `app/services/policy/response_mode.py`; `app/services/response/structured_response_runtime.py` (243–254); `app/services/execution/structured_execution.py` (635–693).

## 12. Execution lifecycle and runtime gates

The function `process_structured_response_action` orchestrates execution, verification, recovery and expiry. It checks that the policy decision refers to the same proposal and incident, returns early for disallowed actions or pending approval, then evaluates the operational mode.

### Runtime prerequisites and failure reasons
| Condition | Reason / outcome |
|---|---|
| Policy does not allow action | `blocked` |
| Approval required but missing | `awaiting_approval` |
| Shadow mode | `shadowed` |
| Executor unavailable | `executor-unavailable` case |
| Verifier unavailable | `verifier-unavailable` case |
| Required rollback unavailable | `rollback-unavailable` case |
| Invalid expiry contract | `containment-expiry-contract-invalid` case |
| Required expiry store unavailable | `containment-expiry-store-unavailable` case |
| Overlapping or uncertain containment | `existing-containment` case |

### Record before invoking Cortex — source excerpt, condensed
```python
store.save_response_action(started_action)
try:
    receipt = executor.execute(proposed_action)
except Exception as exc:
    # Repository code records failure and creates a case.
    ...
```
The actual exception handler updates the action to failed, persists an `ActionExecutionResultRecord` with failure information and creates an incident case. The condensed excerpt omits that handler body for readability; it is not executable replacement code.

Target protection is passed to structured execution and evaluated before the responder call. A target coordination mechanism and unresolved-containment check reduce the risk that multiple incidents independently block the same address and later remove each other’s controls. If the overlap state cannot be established, the runtime errs on the side of withholding the new block.

**Source:** `app/services/response/structured_response_runtime.py` (181–490); `app/services/execution/structured_execution.py` (620–780).

## 13. Independent verification of target state

Cortex execution must be followed by a separate verification operation. The `CortexBlockIpStateVerifier` validates the action and target and calls the configured read-only responder using the authorized target.

### Verification request and illustrative response
```python
payload = self.client.run_responder(
    action="verify_block_ip",
    target=proposed_action.target,
)
```
```json
{
  "success": true,
  "full": {"target": "203.0.113.10", "blocked": true}
}
```
The example is a synthetic responder payload. The verifier requires `full` to be a dictionary, its target to exactly match the authorized target, and its blocked state to be a boolean. A string such as `"true"` is not accepted as a boolean.

| Verification evidence | Result |
|---|---|
| Exact target, `blocked: true` | `SUCCESS` for block verification |
| Exact target, `blocked: false` | `FAILED` for block verification |
| Missing or malformed structured data | Exception, not successful verification |
| Different target | Exception; authorized state not established |
| Invalid original IP or action | Rejected before responder invocation |

The observation includes the target, blocked state, responder ID, action result ID and `cortex_read_only_responder` verification source. This makes the check traceable to the execution result. The unblock verification method uses the same state-query operation but expects `blocked: false` and additionally requires an explicitly successful payload.

A responder’s success message must not be substituted for these state observations. An unsuccessful or uncertain check should remain visible to the operator as an unresolved execution or recovery event.

**Source:** `app/services/cortex/structured_cortex_verifier.py`; `tests/test_structured_cortex_verifier.py`.

## 14. Rollback and recovery contract

The block action is deliberately reversible. `CortexStructuredRollbackExecutor` receives the original proposal and validates that it is a reversible `block_ip` action with the expected `unblock_ip` rollback contract. It does not accept an arbitrary replacement target.

### Rollback dispatch — source excerpt, formatting condensed
```python
cortex_result = self.client.run_responder(
    action="unblock_ip",
    target=proposed_action.target,
)
```
Before dispatch, the executor checks the original action type, reversible flag, rollback action type and empty rollback parameters. It also requires an IP target and validates its address. The result contains the rollback action type, target, responder ID and returned payload.

### Separate verification of the inverse action
The verifier’s `verify_unblocked` method calls the read-only `verify_block_ip` responder. It requires an explicit successful response and an exact target match with a boolean blocked state. If the target is still blocked, the observation is `FAILED`. Only a confirmed absent block results in `SUCCESS` for unblock verification.

### Recovery scenarios
| Scenario | Required handling |
|---|---|
| Block succeeded, verification fails | Preserve failure evidence; follow authorized recovery path |
| Unblock reports success but state remains blocked | Record failed rollback verification; escalate |
| Remote timeout after request | Treat state as uncertain; reconcile before repeating |
| Rollback dependency unavailable before action | Block the reversible action before execution |

A compensating operation is not a replacement for authorization. A successful initial response and a successful rollback are distinct events and should retain separate records. Operators must not manually remove firewall entries without checking their ownership and the associated incident history.

**Source:** `app/services/cortex/structured_cortex_executor.py`, rollback class; `app/services/cortex/structured_cortex_verifier.py`, `verify_unblocked`.

## 15. Temporary containment and durable expiry

The `duration_minutes` parameter defines the intended period of temporary containment. The backend runtime explicitly checks whether the proposal requires containment expiry and whether durable storage is available before executing it.

### Expiry workflow
```text
Authorized temporary block
    ↓
Validate expiry contract and storage
    ↓
Check unresolved containment on same target
    ↓
Execute and independently verify block
    ↓
Maintain durable containment expiry record
    ↓
At due time: authorized recovery / unblock
    ↓
Confirm absent block; record outcome or escalate
```
The runtime imports `ensure_containment_expiry`, `requires_containment_expiry` and `ContainmentExpiryStore`. It also derives a deterministic response action ID and expiry ID when checking for overlapping blocks. The check excludes the action’s own expiry record and treats exceptions as evidence that a new block cannot safely proceed.

### Operational acceptance criteria
| Control | Evidence to retain |
|---|---|
| Duration validated | Original proposal and policy record |
| Expiry persisted | Linked durable expiry record |
| Restart resilience | Expiry survives a controlled service restart |
| Recovery executed | Linked rollback or unblock result |
| State confirmed absent | Independent read-only verification |

The diagram describes the project’s recovery contract, not an exact statement of scheduler timing or internal transaction ordering. A production acceptance test should establish that expiry is recovered after restart, and that a failed verification or uncertain state is not silently marked as complete. Do not assume the Cortex request itself enforces the duration: the reviewed HTTP adapter sends only the target and data type.

**Source:** `app/services/response/structured_response_runtime.py` (48–54, 249–490); project recovery specification and recorded expiry test suite.

## 16. Persistence, auditability and case management

PostgreSQL is AthenaSec’s final system of record. Cortex may maintain its own execution records, but the backend must preserve the relationships that explain why the response was authorized, what was executed and whether it was effective.

### Logical record relationships
| Record | Purpose |
|---|---|
| Proposed action | Exact target, action and parameters |
| Policy decision | Deterministic outcome and authorization basis |
| Approval request | Human decision, identity, expiry and action binding |
| Response action | Execution identity, status and optional approval link |
| Action execution result | Receipt, error and execution details |
| Verification record | Independent observation of target state |
| Rollback / expiry | Compensating action and temporary containment lifecycle |
| Incident case / audit | Exceptions, operator review and event history |

The backend creates a `ResponseActionRecord` with status `started` before invoking the executor. When dispatch raises an exception, it updates the action to failed, saves a failed result and creates a case. The approval endpoint also emits the `approval_decided` audit event with the proposed-action ID, decision status, operator identity and reason.

The runtime uses deterministic UUID-derived identifiers in selected paths. Those identifiers support consistent record correlation; they should not be interpreted as a guarantee of exactly-once remote side effects. A request may time out after the remote service has already changed state.

### Review procedure
Trace an incident from the proposal through the policy decision and approval (if required), then compare the response action, execution receipt and independent verification. Check whether recovery is due or has occurred and whether unresolved failures created a case. The React interface should obtain all of this information through backend APIs, never by connecting directly to Cortex with a privileged credential.

**Source:** `app/services/execution/structured_execution.py`; `app/services/response/structured_response_runtime.py`; `app/main.py` (4375–4408).

## 17. Troubleshooting and safe operational checks

Troubleshooting should identify the failing layer rather than bypassing the security boundary. Use an approved isolated environment for response tests. Preserve existing databases, containers and configuration files.

| Symptom | Investigation and safe next action |
|---|---|
| Missing Cortex variables | Compare the environment contract with installer-generated settings; do not print secrets |
| TLS connection error | Check CA readability, chain and hostname |
| HTTP 401 / 403 | Verify credential validity and responder permissions |
| HTTP 404 | Check configured base URL and registered responder ID |
| Request timeout | Inspect service health and reconcile target state before retry |
| `awaiting_approval` | Confirm policy and authorized operator decision |
| `shadowed` / blocked | Inspect response mode, kill switch and target protection |
| Verification malformed | Check the read-only responder response schema |
| Existing containment case | Inspect unresolved expiry records for the same target |
| Rollback failure | Preserve evidence and escalate; do not claim recovery |

### Read-only backend service diagnostics
```bash
systemctl status athenasec-backend --no-pager
journalctl -u athenasec-backend -n 100 --no-pager
```
The unit name is from the project’s recorded deployment; confirm it on the target host. Restrict log sharing to authorized reviewers and redact credentials and sensitive incident data. Avoid dumping the complete process environment or secret file contents.

If a responder catalogue or reverse proxy is changed, confirm all three IP operations using the actual backend-to-service contract. Run the focused regression suite, then an authorized lab test with a disposable target and a verified recovery path. Do not enable execution solely because a health check is green.

## 18. Testing evidence and reproducibility

The recorded 1–2 December 2026 white-box retest used branch `Athenasec`, commit `9181451`. The project reported 2,017 passed top-level tests across backend, endpoint responder and service panel/installer after retests, with zero failures or skips. These are historical results, not tests executed during document preparation.

| Historical FR09 test group | Passed |
|---|---:|
| Cortex executor | 2 |
| Structured Cortex executor | 12 |
| Structured Cortex runtime | 8 |
| Structured Cortex verifier | 11 |
| Structured execution / response runtime | 13 / 9 |
| Job completion gate | 5 |
| Endpoint responder retest | 168 |

Source-reviewed test files confirm coverage of exact targets, invalid parameter values, unsupported action types, missing responder configuration, false block state, wrong verification targets and rollback verification. Test doubles prove the backend contract; they do not independently prove a live firewall state change.

### Reproduce focused backend tests (PowerShell)
```powershell
Set-Location ./platform/backend
python -m pytest -q tests/test_cortex_client.py `
  tests/test_structured_cortex_executor.py `
  tests/test_structured_cortex_runtime.py `
  tests/test_structured_cortex_verifier.py
python -m pytest
```
Run in the repository’s activated, correctly provisioned Python environment. The commands above do not intentionally invoke a real Cortex responder; review test configuration before running the full suite. Save the command, commit SHA, test output and any skips. A separate approved live test must record the action, verification, expiry and unblock state. Never use actual production targets for routine regression testing.

## 19. Source index and maintenance checklist

Repository: https://github.com/AthenaSecAI/AthenaSec/tree/Athenasec

The following source files were read directly on 7 December 2026. Paths are relative to `platform/backend/`. Blob SHA prefixes identify the reviewed file contents (not commit IDs).

| File | Blob SHA prefix |
|---|---|
| `app/services/cortex/cortex_config.py` | 1ed34958e778 |
| `app/services/cortex/cortex_client.py` | 000f4d1edce7 |
| `app/services/cortex/structured_cortex_executor.py` | 64e11704284a |
| `app/services/cortex/structured_cortex_verifier.py` | 28f1620c5ceb |
| `app/services/cortex/cortex_executor.py` | 0642949160ab |
| `app/services/http_tls.py` | d6a98ff4575f |
| `app/services/execution/structured_execution.py` | f3fa27140953 |
| `app/services/response/structured_response_runtime.py` | 389676548f9d |
| `app/services/policy/response_mode.py` | 063f716dbab8 |
| `app/main.py` | 7e3b7c040894 |
| `tests/test_cortex_client.py` | 5709ad04feb7 |
| `tests/test_structured_cortex_executor.py` | cced433e71c0 |
| `tests/test_structured_cortex_runtime.py` | 8fc2e75d234a |
| `tests/test_structured_cortex_verifier.py` | 47f71d56eef0 |

### Before merging this documentation
- Confirm the intended branch and documentation directory; review the selected excerpts against HEAD.
- Verify current deployment-specific responder IDs, proxy behavior and installer paths privately; do not commit credentials.
- Update the historical test numbers only from a new saved run; document any skipped tests.
- Keep this guide aligned with V2 deterministic authorization, exact action binding, recovery and case handling.

**Contribution scope:** technical documentation, source traceability, configuration reference, operational safeguards and test reproduction guidance. The guide does not modify production code or claim individual authorship of the underlying implementation.

