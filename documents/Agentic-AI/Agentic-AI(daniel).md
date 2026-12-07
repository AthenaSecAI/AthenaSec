# AthenaSec — Agentic AI Investigation Engine

## 1. Scope

AthenaSec's agentic investigation engine turns structured security alerts into evidence-grounded investigations, risk assessments and policy-evaluated response proposals. It combines a trained classification model, a local language model, a bounded LangGraph workflow and deterministic verification and policy services. The agent is not an unrestricted autonomous administrator: reasoning and recommendation are separated from execution authority.

The primary supported investigation scenarios are SSH brute force and privilege-related activity, with benign and unknown outcomes retained where appropriate. The engine can recognize uncertainty and obtain more evidence rather than forcing every event into a confirmed attack category. This document describes the inspected `Athenasec` branch and later recorded deployment behavior through 7 December 2026.

## 2. Architecture and graph composition

`platform/backend/app/graph/graph.py` constructs a LangGraph `StateGraph` using `InvestigationState`, declared in `app/graph/state.py`. Dependencies such as the classifier, MISP client, evidence provider, analyzer, response proposer and policy provider are supplied during graph construction. This permits isolated testing of individual boundaries and the full graph without invoking live responders.

```mermaid
flowchart TD
    S([Start]) --> N[normalize_alert]
    N --> ML[classify_with_ml if configured]
    ML --> MI[enrich_with_misp if configured]
    MI --> A[analyze_alert]
    A --> ES[assess_evidence_sufficiency]
    ES -->|More evidence within budget| E[gather_evidence]
    E --> A
    ES -->|Sufficient or stop condition| V[verify_analysis]
    V --> R[calculate_risk]
    R -->|Structured proposer configured| P[propose_response]
    P --> AR[assess_action_risk]
    AR --> AP[evaluate_action_policy_v2]
    AP --> LP[evaluate_policy]
    R -->|No structured proposer| LP
    LP --> RP[create_response_plan]
    RP --> F[finalize_investigation]
    F --> END([End])
```

The optional ML and MISP nodes are bypassed when their dependencies are not supplied; the diagram represents the integrated path. The graph finalizes an investigation even if evidence remains inadequate. A finalized investigation is not necessarily verified and does not imply a permitted response. Actual execution is coordinated outside the graph through the backend's authorized response lifecycle.

### Node responsibilities

| Node | Input and output responsibility |
|---|---|
| `normalize_alert` | Normalize incoming security data and initialize investigation context |
| `classify_with_ml` | Obtain classification, confidence and model version; preserve inference errors |
| `enrich_with_misp` | Extract relevant indicators and retrieve threat intelligence, with explicit errors |
| `analyze_alert` | Ask the local model for structured conclusions, evidence references and evidence requests |
| `assess_evidence_sufficiency` | Determine whether the available evidence covers required investigative facts |
| `gather_evidence` | Execute supported evidence retrieval through the evidence provider |
| `verify_analysis` | Apply independent deterministic checks to the analysis and evidence |
| `calculate_risk` | Construct risk context and compute incident risk |
| `propose_response` | Produce and validate a structured action proposal |
| `assess_action_risk` | Evaluate the operational risk of the proposed action |
| `evaluate_action_policy_v2` | Evaluate the structured action against the current action policy |
| `evaluate_policy` | Evaluate the investigation-level policy path retained in the graph |
| `create_response_plan` | Build the recorded response plan |
| `finalize_investigation` | Finalize the structured investigation output |

## 3. State and persistence

`InvestigationState` is a typed dictionary with optional fields. It contains the original `SecurityAlertInput`, normalized event, ML prediction and error, MISP enrichment and error, evidence records, sufficiency assessment, budget exhaustion flag, analysis verification, investigation trace, risk context and assessment, response proposal, action-risk assessments, policy decisions, approval requests and incident/investigation identifiers.

The iteration counter and status control the bounded evidence loop. Status values distinguish received, normalized, analyzing, evidence gathered, verified, verification failed, budget exhausted, response proposed/blocked and complete states. The backend persists investigation and incident records and their associated action decisions in PostgreSQL. The graph state itself should not be confused with a guarantee that an external mutation has occurred or that an individual graph node is durably checkpointed.

Incident IDs connect related alerts; investigation IDs distinguish individual investigation revisions. A reassessment may incorporate new evidence without overwriting previous decisions or replaying a previously executed response. Correlation occurs in the wider backend investigation service; it is not merely a language-model prompt feature.

## 4. Machine learning implementation

The recorded runtime model is `athenasec-classifier-v3`, a supervised logistic-regression classifier selected after comparison with alternative models. The inspected dependency manifest also contains scikit-learn and XGBoost; dependency availability does not mean every algorithm is active in production.

`app/ml/runtime_config.py` loads the configured model through `app/ml/model_loader.py`. `app/ml/runtime_classifier.py` constructs a feature vector using `app/ml/feature_extractor.py`, calls `predict` and `predict_proba`, checks the class/probability relationship, and returns an `AttackPrediction` with classification, confidence and model version. The model artifact path is supplied by environment configuration. Loading an untrusted serialized Python model is unsafe; artifacts must be trusted and compatible with the feature schema and installed libraries.

The recorded v3 feature contract comprises fifteen values:

| Feature category | Features |
|---|---|
| Detection context | `rule_level`, `rule_frequency`, `failed_attempts` |
| Target context | `privileged_target`, `has_target_user`, `has_agent` |
| Network context | `source_port`, `destination_port`, `has_source_ip` |
| Rule context | `mitre_id_count`, `rule_group_count` |
| Behavioral indicators | `is_sudo_event`, `is_account_change_event`, `is_privilege_group_change`, `has_command` |

Primary model labels are `benign`, `brute_force` and `privilege_misuse`. Investigation-level classifications also include privilege escalation and unknown, which must not be represented as independently trained model classes without evaluation evidence. If the model cannot load or infer, the runtime retains an error/unavailable classification path instead of treating the event as harmless.

Training and runtime use compatible parser/feature semantics. Historical training work used dataset-derived behavioral provenance and Wazuh replay observations. Logistic Regression, Random Forest, ExtraTrees and XGBoost were evaluated; the selected candidate favored generalization rather than a perfect small-split score. The available evaluation evidence has limited class support and small held-out samples, so no fleet-wide accuracy or universal detection claim is made. Model confidence on an individual live event is not an accuracy metric. A fresh, independent labeled evaluation remains appropriate before broader deployment.

## 5. Evidence-grounded reasoning

The local model receives normalized event context, ML prediction, MISP enrichment and immutable evidence references. `app/llm.py` defines the structured analysis contract and grounding instructions, using the Ollama/LangChain integration. Production observations identify `qwen3:4b` as the configured model; the inspected source has a different default, so the actual runtime model is environment-dependent.

Evidence records carry stable IDs. Model outputs must refer to supplied IDs, preserve exact observed identifiers and express unsupported facts as uncertainties. The allowed evidence categories in the inspected analysis prompt include authentication history, source endpoint context, privilege activity and related security events. The model is instructed to request no more than two categories at a time and avoid repeating evidence already present. Independent application checks remain necessary because prompts alone are not a security boundary.

```mermaid
sequenceDiagram
    participant G as Investigation graph
    participant L as Local model
    participant E as Evidence provider
    participant V as Deterministic verifier
    G->>L: Alert, predictions and existing evidence IDs
    L-->>G: Structured analysis and missing facts
    loop While evidence is needed and budget permits
        G->>E: Supported scoped evidence requests
        E-->>G: Observations or explicit retrieval errors
        G->>L: Updated evidence context
        L-->>G: Revised analysis and uncertainties
    end
    G->>V: Analysis and actual evidence
    V-->>G: Verification result and limitations
```

`app/graph/routing.py` evaluates sufficiency, outstanding requests, source-specific investigation budgets and stop conditions. Repeated requests and exhausted budgets must not create indefinite inference loops. Missing authentication evidence can prevent an otherwise plausible privilege-related conclusion from becoming an executable response. A successful authentication event alone can be useful contextual evidence without representing an incident requiring containment.

The evidence provider retrieves scoped observations, including Wazuh Indexer evidence where configured. The source endpoint and observed actor must remain distinguishable from the monitoring agent and enforcement target. Empty, malformed or unavailable evidence must not be represented as a positive finding.

## 6. Risk assessment and recommendation

Incident risk and action risk are deliberately separate. Incident risk describes the potential severity of observed activity; action risk describes the operational consequences of the proposed response, including target sensitivity, reversibility and scope. A high incident score does not automatically justify a high-impact action.

`app/graph/nodes/risk.py` constructs `RiskContext` from fields including failed attempts, privileged target, successful authentication, observed privilege change, policy violation and asset criticality, then calls the deterministic risk engine. `app/graph/nodes/assess_action_risk.py` evaluates the proposed action using separate context. The model produces a structured recommendation, not a shell command or unrestricted tool invocation.

A conceptual example of the proposal contract is shown below. The values are illustrative, not production evidence or an executable request.

```json
{
  "action": "block_ip",
  "target": "192.0.2.10",
  "duration_minutes": 5,
  "rationale": "Corroborated repeated authentication failures",
  "evidence_refs": ["E001", "E002"]
}
```

The actual field names and accepted values are defined in `app/schemas.py` and the current structured proposal contract. The documentation address above is not an authorized target. A proposal must be checked for evidence support, valid target identity, policy eligibility and bounded duration.

## 7. Deterministic authorization and human oversight

The structured action-policy implementation uses a versioned catalogue and policy documents. The observed outcomes include `AUTO_ALLOWED`, `APPROVAL_REQUIRED` and `NOT_ALLOWED`. These values determine eligibility, not proof of execution. Earlier investigation-level policy records coexist with the structured action policy, so the UI and storage must show the correct action-specific decision.

| Control | Function |
|---|---|
| Evidence verification | Stops unsupported or stale recommendations from becoming executable |
| Action policy | Enforces permitted operation, target scope, risk and duration limits |
| Target protection | Prevents action against protected management/infrastructure targets |
| Runtime controls | SHADOW withholds execution; operator stop independently disables execution |
| Approval | Binds an authorized decision to the specific action, target and policy |
| Dispatch validation | Rechecks current eligibility and prevents duplicate/overlapping execution |
| Independent verification | Determines whether the intended operation actually took effect |

Bounded automatic IPv4 containment has been demonstrated. Administrator approval remains mandatory for enrolled account locking, even when runtime is autonomous. Later deployed corrections check account expiry during proposal binding and after approval, avoiding dispatch against an ineligible account. Recovery and reconciliation must preserve unknown outcomes rather than resubmit an uncertain mutation automatically.

The terms autonomous and supervised refer to runtime and policy-governed workflows, not independent authority granted to the LLM. SHADOW allows investigation and policy evaluation while withholding enforcement. A production test confirmed that an `AUTO_ALLOWED` response was blocked by runtime controls as intended.

## 8. Implementation map

All paths below are relative to `platform/backend/`.

| Path | Role |
|---|---|
| `app/graph/graph.py`, `app/graph/state.py`, `app/graph/routing.py` | Workflow topology, state and conditional routing |
| `app/graph/nodes/normalize.py`, `classify_ml.py` | Normalization and classifier integration |
| `app/graph/nodes/misp_enrichment.py`, `analyze.py` | Enrichment and model reasoning |
| `app/graph/nodes/gather_evidence.py`, `evidence_sufficiency.py`, `verify_analysis.py` | Evidence acquisition and verification |
| `app/graph/nodes/risk.py`, `propose_response.py`, `assess_action_risk.py`, `action_policy.py` | Risk and structured response decisions |
| `app/graph/nodes/policy.py`, `response_plan.py`, `finalize.py` | Policy, planning and completion |
| `app/ml/runtime_config.py`, `runtime_classifier.py`, `feature_extractor.py`, `model_loader.py` | ML runtime |
| `app/llm.py` | Structured local-model communication |
| `app/services/investigations/incident_correlator.py` | Incident correlation |
| `app/services/investigations/operational_event_investigation.py` | Operational-event handling |
| `app/services/policy/structured_action_policy.py` | Structured action policy |
| `app/main.py` | Graph and service wiring, scheduling and execution gates |

## 9. Validation and limitations

| Demonstrated behavior | Evidence boundary |
|---|---|
| Live brute-force classification | Recorded ML v3 prediction agreed with evidence-verified analysis in a scoped test; not a model-accuracy evaluation |
| Automatic bounded response | Verified investigation led to policy-authorized five-minute IP containment and independently verified restoration |
| Safe verification failure | Inadequate evidence and expired target eligibility withheld actions rather than manufacturing conclusions |
| Reassessment handling | Ten dedicated regression tests passed in the later repair; first eligible live reassessment containment remains pending |
| Enrichment | Positive MISP result traversed the graph and persisted in disposable PostgreSQL; live positive investigation acceptance pending |
| Workload control | Controlled replay preserved up to 10,000 events using simulated AI/dispatch; not a live end-to-end performance guarantee |

The system is limited by telemetry quality, supported evidence categories, model context and inference resources, the trained class set, policy scope and target-specific execution availability. Historical investigation samples showed substantial evidence-budget exhaustion; later targeted repairs do not establish a new global verification rate. Some enrolled response outcomes remain unverified, and historical permission/receipt uncertainty is retained. Future work should include labeled scenario evaluation, independent calibration, evidence retrieval quality metrics, live model workload measurements and broader controlled endpoint acceptance.

See [Backend and Environment Architecture](Backend-Environment-Architecture.md) for deployment and persistence, [Athena AI](Athena-AI.md) for interactive assistance, [Wazuh](Wazuh.md) for telemetry and [MISP](MISP.md) for enrichment.

References: [AthenaSec source branch](https://github.com/AthenaSecAI/AthenaSec/tree/Athenasec), [LangGraph](https://docs.langchain.com/oss/python/langgraph/overview), [Ollama](https://ollama.com/), [scikit-learn](https://scikit-learn.org/stable/).
