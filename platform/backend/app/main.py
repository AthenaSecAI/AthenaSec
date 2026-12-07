import logging
import json
import os
import secrets
from contextlib import asynccontextmanager, nullcontext
from threading import BoundedSemaphore, Lock

from app.services.runtime.recovery_loop import RecoveryLoop
from app.services.runtime.wazuh_intake import WazuhIntakeLimit
from time import monotonic
from app.services.cortex.recovery import reconcile_cortex_action

import psycopg
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from uuid import UUID

from fastapi import (
    Body,
    Depends,
    Path,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
)
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from app.ml.operational_events import (
    operational_event_reason,
)
from app.services.investigations.operational_event_investigation import (
    build_operational_event_investigation,
)
from app.llm import (
    ModelUnavailable,
    inference_load,
    propose_security_response,
)
from app.chat.api import register_chat_routes
from app.chat.phrasing import build_phraser_from_env
from app.chat.knowledge.service import KnowledgeBase
from app.chat.knowledge.store import InMemoryKnowledgeStore, build_knowledge_store_from_env
from app.chat.service import ChatSources
from app.chat.store import InMemoryChatStore, build_chat_store_from_env
from app.ml.runtime_config import (
    build_live_ml_classifier,
)
import app.services.cortex.cortex_config as cortex_config

from app.graph.graph import (
    build_investigation_graph,
)
from app.schemas import (
    ActionPolicyContent,
    ActionPolicyDocument,
    ActionPolicyUpdateRequest,
    ActionPolicyVersionListResponse,
    AlertDetail,
    ApprovalActionDetail,
    AlertListResponse,
    AlertQueueResponse,
    AlertWorkflowRecord,
    CaseActionRecord,
    CaseActionUpdateRequest,
    CaseNoteRecord,
    CaseWorkflowRecord,
    StatusChangeRequest,
    ConfigurationDocument,
    ConfigurationUpdateRequest,
    ConfigurationValues,
    PasswordChangeRequest,
    AccountActivityEntry,
    AccountActivityResponse,
    ResponseRun,
    ResponseRunListResponse,
    InvestigationResponses,
    ProposedResponseView,
    ResponseStep,
    ProfileDocument,
    ProfileUpdateRequest,
    UserSettings,
    UserCredentialsResponse,
    MfaResetResponse,
    UserStatusRequest,
    UserWriteRequest,
    ApprovalDecisionRequest,
    ApprovalListResponse,
    ApprovalRequestRecord,
    AttackClassification,
    AttackPrediction,
    AuditEvent,
    AuditListResponse,
    AuditRecord,
    AuditResult,
    Case,
    CaseListResponse,
    ChainVerification,
    DashboardSummary,
    DashboardWindow,
    HealthEventListResponse,
    HealthSeverity,
    IncidentCaseStatus,
    CaseRecord,
    InvestigationListResponse,
    IncidentAlertRecord,
    PolicyDocument,
    PolicyUpdateRequest,
    PolicyVersionListResponse,
    PolicyVersionSummary,
    SystemHealth,
    InvestigationResponse,
    BrowserResponseModeRequest,
    RuntimeControlUpdateRequest,
    SecurityAlertInput,
    UserListResponse,
    UserRecord,
    UserRole,
)
from app.services.audit.audit_service import (
    create_audit_record,
    create_incident_audit_record,
)
from app.services.audit.audit_store import (
    AuditStore,
    SQLiteAuditStore,
)
from app.services.response.autonomous_response import ResponseExecutor
from app.services.cases.case_service import (
    create_case_record,
)
from app.services.investigations.investigation_store import (
    build_alert_list,
    InvestigationStore,
    PostgresInvestigationStore,
    SQLiteInvestigationStore,
)
from app.tools.wazuh_alert_parser import (
    parse_wazuh_alert,
)
from app.services.misp.misp_config import (
    build_live_misp_client,
)
from app.services.storage.persistence_config import (
    build_alert_workflow_store_from_env,
    build_settings_store_from_env,
    build_case_workflow_store_from_env,
    build_incident_response_store_from_env,
    build_health_event_store_from_env,
    build_operator_audit_store_from_env,
    build_action_policy_store_from_env,
    build_response_policy_store_from_env,
    build_persistence_stores_from_env,
    build_runtime_control_store_from_env,
    build_target_protection_store_from_env,
    build_containment_expiry_store_from_env,
)
from app.services.dashboard.list_pagination import (
    DEFAULT_LIST_LIMIT,
    MAX_LIST_LIMIT,
    InvalidCursor,
    as_utc,
    paginate,
)
import app.services.dashboard.dashboard_summary as dashboard_module
from app.services.dashboard.dashboard_summary import build_dashboard_summary
from app.services.investigations.alert_queue import incident_queue
from app.services.investigations.incident_report import summarize_detections
from app.services.response.structured_response_runtime import ensure_structured_incident_case
from app.services.investigations.report_history import ReportSnapshot, ReportVersion
from app.services.investigations.reassessment import material_change
from app.services.cases.case_view import (
    build_case,
    case_matches,
)
from app.services.runtime.settings_store import (
    InMemorySettingsStore,
    SettingsSchemaNotReady,
    SettingsVersionConflict,
)
from app.services.investigations.alert_workflow_store import (
    AlertWorkflowSchemaNotReady,
    InMemoryAlertWorkflowStore,
)
from app.services.cases.case_workflow_store import (
    CaseWorkflowSchemaNotReady,
    InMemoryCaseWorkflowStore,
    PostgresCaseWorkflowStore,
)
import app.services.health.health_probes as health_module
from app.services.health.health_event_store import (
    HealthSchemaNotReady,
    InMemoryHealthEventStore,
)
from app.services.health.health_probes import default_probes
from app.services.health.system_health import build_system_health
from app.services.policy.policy_document import (
    build_policy_document,
    read_protected_targets,
)
from app.services.containment.containment_expiry import containment_expiry_id
from app.services.cortex.enforcement_binding import action_binding_pin, canonical_containment, load_enforcement_bindings
from app.services.cortex.host_input_binding import (
    manager_input_binding, native_public_block,
    native_kernel_host,
    native_manager_host,
)
from app.services.policy.action_catalogue import (
    AGENT_ACTION_KEYS,
    canonical_protected_target,
    canonical_enforcement_scope,
    block_target_in_scope,
    ip_policy_match,
    technical_block_protection,
    target_is_protected,
    validate_action_policy,
    whitelist_entry,
)
from app.services.policy.action_policy_store import (
    ActionPolicySchemaNotReady,
    ActionPolicyVersionConflict,
    InMemoryActionPolicyStore,
    PostgresActionPolicyStore,
    current_or_default,
    default_document,
)
from app.services.policy.response_policy_store import (
    InMemoryResponsePolicyStore,
    PolicySchemaNotReady,
    PolicyVersionConflict,
)
from app.services.audit.operator_audit_store import (
    InMemoryOperatorAuditStore,
    PostgresOperatorAuditStore,
    OperatorAuditSchemaNotReady,
    incident_event_view,
    view_matches,
)
from app.services.investigations.benign_investigation import (
    build_benign_investigation,
)
from app.services.investigations.incident_correlator import (
    is_authentication_success,
    correlate_or_create_incident,
    ssh_authentication_kind,
    authentication_attempt_summary,
    wazuh_event_scope,
)
from app.services.investigations.ml_classifier import (
    MLClassifier,
)
from app.services.investigations.investigation_lifecycle import (
    build_investigation_id,
    persist_investigation_lifecycle,
)
from app.services.storage.incident_response_store import (
    IncidentResponseStore,
    InMemoryIncidentResponseStore,
    PostgresIncidentResponseStore,
)
from app.services.risk.response_risk_lifecycle import (
    persist_response_risk_lifecycle,
)
from app.services.policy.action_policy_lifecycle import (
    persist_action_policy_lifecycle,
)
from app.services.policy.structured_action_policy import (
    apply_structured_action_policy,
    process_structured_policy_outcomes,
)
from app.services.approvals.approval_resolution import (
    resolve_approval_request,
)
from app.services.response.structured_response_runtime import (
    process_structured_response_action,
)
from app.services.policy.response_mode import (
    normalize_response_mode,
)
from app.services.runtime.runtime_control import (
    RuntimeControlManager,
)
from app.services.runtime.runtime_control_store import (
    InMemoryRuntimeControlStore,
)
from app.services.execution.target_protection import (
    PersistentTargetProtectionRegistry,
    initialize_target_protection_store_from_env,
)
from app.services.execution.target_protection_store import (
    InMemoryTargetProtectionStore,
)
from app.services.containment.containment_expiry_store import (
    InMemoryContainmentExpiryStore,
    PostgresContainmentExpiryStore,
)
from app.services.execution.target_operation_coordinator import (
    InMemoryTargetOperationCoordinator,
    PostgresTargetOperationCoordinator,
    containment_targets_overlap,
)
from app.services.risk.action_risk_context import (
    make_action_risk_context_provider,
)
from app.services.auth.operator_identity import (
    build_operator_identity_store_from_env,
)
from app.services.auth.web_auth import (
    SESSION_COOKIE_NAME,
    InvalidCredentials,
    UserConflict,
    UsersSchemaNotReady,
    build_browser_auth_store_from_env,
)


class BrowserLoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=1024)


class BrowserMfaRequest(BaseModel):
    challenge: str = Field(min_length=1, max_length=200)
    code: str = Field(min_length=6, max_length=6)


class BrowserMfaSetupConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6)


def _read_autonomous_response_enabled() -> bool:
    value = os.getenv(
        "AUTONOMOUS_RESPONSE_ENABLED",
        "false",
    )

    return value.strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


DEFAULT_CORS_ORIGINS = "http://localhost:5173"


def _read_cors_origins(
    configured: list[str] | None = None,
) -> list[str]:
    if configured is None:
        raw = os.getenv(
            "ATHENASEC_CORS_ORIGINS",
            DEFAULT_CORS_ORIGINS,
        )
        configured = raw.split(",")

    origins = [
        origin.strip().rstrip("/")
        for origin in configured
        if origin.strip()
    ]

    # Browser login uses a session cookie, so credentials are allowed and
    # origins must be explicit. A wildcard is refused rather than ignored.
    if "*" in origins:
        raise ValueError(
            "ATHENASEC_CORS_ORIGINS must list explicit origins; "
            "'*' is not allowed because credentials are enabled."
        )

    return origins


# The only routes open while a temporary password is in use
PASSWORD_CHANGE_PATHS = frozenset({
    "/api/v1/auth/me",
    "/api/v1/auth/logout",
    "/api/v1/me/password",
})

# The only routes open to a new account that has not set up its authenticator app yet
MFA_SETUP_PATHS = frozenset({
    "/api/v1/auth/me",
    "/api/v1/auth/logout",
    "/api/v1/me/mfa/setup",
    "/api/v1/me/mfa/confirm",
})


def create_app(
    investigation_graph: Any = None,
    investigation_store: (
        InvestigationStore | None
    ) = None,
    wazuh_ingest_key: str | None = None,
    response_executor: (
        ResponseExecutor | None
    ) = None,
    autonomous_response_enabled: (
        bool | None
    ) = None,
    audit_store: (
        AuditStore | None
    ) = None,
    ml_classifier: (
        MLClassifier | None
    ) = None,
    incident_response_store: (
        IncidentResponseStore | None
    ) = None,
    structured_action_executor: Any = None,
    structured_action_verifier: Any = None,
    structured_rollback_executor: Any = None,
    response_mode: str | None = None,
    operator_control_key: str | None = None,
    runtime_control_store: Any = None,
    target_protection_registry: Any = None,
    target_protection_store: Any = None,
    containment_expiry_store: Any = None,
    target_operation_coordinator: Any = None,
    operator_identity_store: Any = None,
    browser_auth_store: Any = None,
    cors_origins: list[str] | None = None,
    operator_audit_store: Any = None,
    case_workflow_store: Any = None,
    alert_workflow_store: Any = None,
    settings_store: Any = None,
    response_policy_store: Any = None,
    action_policy_store: Any = None,
    health_event_store: Any = None,
    health_probes: Any = None,
    chat_store: Any = None,
    chat_phraser: Any = None,
    knowledge_store: Any = None,
) -> FastAPI:
    console_only = os.getenv("ATHENASEC_CONSOLE_ONLY", "false").strip().lower() == "true"
    require_investigation_auth = console_only or (
        os.getenv("ATHENASEC_REQUIRE_INVESTIGATION_AUTH", "false").strip().lower() == "true"
    )

    @asynccontextmanager
    async def lifespan(_app):
        if (console_only and not configured_wazuh_ingest_key) or (
            os.getenv("ATHENASEC_RECOVERY_WORKER_ENABLED", "true").strip().lower() == "false"
        ):
            recovery_worker.state = {"status": "disabled"}
            automatic_response_worker.state = {"status": "disabled"}
            yield
            return
        async with (recovery_worker.running(), automatic_response_worker.running(),
                    wazuh_fifo_worker.running(), wazuh_urgent_worker.running()):
            yield

    app = FastAPI(
        title="AthenaSec Agent API",
        lifespan=lifespan,
        version="0.5.0",
        description=(
            "Agentic cybersecurity investigation "
            "service for AthenaSec."
        ),
    )

    configured_cors_origins = _read_cors_origins(
        cors_origins
    )

    if configured_cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=configured_cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT"],
            allow_headers=["*"],
        )

    configured_ml_classifier = (
        ml_classifier
    )

    if target_protection_registry is not None:
        configured_target_protection_registry = (
            target_protection_registry
        )

    else:
        if target_protection_store is not None:
            configured_target_protection_store = (
                target_protection_store
            )

        elif (
            investigation_store is None
            or audit_store is None
        ):
            configured_target_protection_store = (
                build_target_protection_store_from_env()
            )

        else:
            configured_target_protection_store = (
                InMemoryTargetProtectionStore()
            )

        protection_snapshot = initialize_target_protection_store_from_env(
            configured_target_protection_store, include_network=False
        )
        if protection_snapshot.protected_ips or protection_snapshot.allowlisted_ips:
            raise RuntimeError("Import legacy network protections into the published policy before starting.")

        configured_target_protection_registry = (
            PersistentTargetProtectionRegistry(
                configured_target_protection_store
            )
        )

    def action_policy_in_force():
        # The administrator's newest action policy, or the built-in default before
        # one is saved (or while the table is not migrated yet).
        try:
            return current_or_default(configured_action_policy_store)
        except ActionPolicySchemaNotReady:
            return default_document()

    from app.services.cortex.enrolled_runtime import (
        SUPPORTED as enrolled_actions, from_environment as build_enrolled_runtime,
        is_manager_target_observation, manager_account_observation,
    )

    enrolled_runtime = None
    base_action_risk_context = make_action_risk_context_provider(configured_target_protection_registry)

    def enrolled_risk_context(action, state):
        context = base_action_risk_context(action, state)
        if enrolled_runtime is None or action.action_type not in enrolled_actions:
            return context
        origin = state.get("alert")
        if enrolled_runtime.asset(origin) is None or state.get("trusted_endpoint_origin") is not True:
            return context
        try:
            enrolled_runtime.bind_proposal(
                action, origin, action_policy_in_force(),
                account_observation=state.get("manager_account_observation"),
            )
        except Exception as exc:
            logging.getLogger(__name__).warning("Endpoint evidence binding unavailable: %s", type(exc).__name__)
            return context.model_copy(update={"protected_target": True})
        return base_action_risk_context(action, state)

    if investigation_graph is not None:
        graph = investigation_graph

    else:
        if (
            configured_ml_classifier
            is None
        ):
            configured_ml_classifier = (
                build_live_ml_classifier()
            )

        misp_client = (
            build_live_misp_client()
        )

        graph = build_investigation_graph(
            ml_classifier=(
                configured_ml_classifier
            ),
            misp_client=misp_client,
            response_proposer=(
                propose_security_response
            ),
            action_risk_context_provider=enrolled_risk_context,
            # The administrator's whitelist and blacklist, read for every investigation
            action_policy_provider=action_policy_in_force,
        )

    default_investigation_store = None
    default_audit_store = None

    if (
        investigation_store is None
        or audit_store is None
    ):
        (
            default_investigation_store,
            default_audit_store,
        ) = build_persistence_stores_from_env()

    store = (
        investigation_store
        if investigation_store is not None
        else default_investigation_store
    )

    configured_audit_store = (
        audit_store
        if audit_store is not None
        else default_audit_store
    )

    if health_event_store is not None:
        configured_health_event_store = health_event_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_health_event_store = (
            build_health_event_store_from_env()
        )

    else:
        configured_health_event_store = (
            InMemoryHealthEventStore()
        )

    default_health_probes = None
    health_started_at = health_module.utc_now()

    if response_policy_store is not None:
        configured_response_policy_store = response_policy_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_response_policy_store = (
            build_response_policy_store_from_env()
        )

    else:
        configured_response_policy_store = (
            InMemoryResponsePolicyStore()
        )

    if action_policy_store is not None:
        configured_action_policy_store = action_policy_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_action_policy_store = build_action_policy_store_from_env()

    else:
        configured_action_policy_store = InMemoryActionPolicyStore()

    if case_workflow_store is not None:
        configured_case_workflow_store = case_workflow_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_case_workflow_store = (
            build_case_workflow_store_from_env()
        )

    else:
        configured_case_workflow_store = (
            InMemoryCaseWorkflowStore()
        )

    if chat_store is not None:
        configured_chat_store = chat_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_chat_store = build_chat_store_from_env()

    else:
        configured_chat_store = InMemoryChatStore()

    if knowledge_store is not None:
        configured_knowledge_store = knowledge_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_knowledge_store = build_knowledge_store_from_env()

    else:
        configured_knowledge_store = InMemoryKnowledgeStore()

    configured_knowledge_base = KnowledgeBase(configured_knowledge_store)

    if alert_workflow_store is not None:
        configured_alert_workflow_store = alert_workflow_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_alert_workflow_store = build_alert_workflow_store_from_env()

    else:
        configured_alert_workflow_store = InMemoryAlertWorkflowStore()

    if settings_store is not None:
        configured_settings_store = settings_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_settings_store = build_settings_store_from_env()

    else:
        configured_settings_store = InMemorySettingsStore()

    def configuration_in_force() -> ConfigurationDocument:
        # The administrator's saved configuration, or the defaults before one is saved
        try:
            saved = configured_settings_store.get("configuration")
        except SettingsSchemaNotReady:
            saved = None

        if saved is None:
            return ConfigurationDocument()

        return ConfigurationDocument(
            **ConfigurationValues(**saved.document).model_dump(),
            version=saved.version, updated_at=saved.updated_at, updated_by=saved.updated_by,
        )

    if operator_audit_store is not None:
        configured_operator_audit_store = operator_audit_store

    elif (
        default_investigation_store is not None
        or default_audit_store is not None
    ):
        configured_operator_audit_store = (
            build_operator_audit_store_from_env()
        )

    else:
        configured_operator_audit_store = (
            InMemoryOperatorAuditStore()
        )

    if (
        incident_response_store
        is not None
    ):
        configured_incident_response_store = (
            incident_response_store
        )

    elif (
        default_investigation_store
        is not None
        or default_audit_store
        is not None
    ):
        configured_incident_response_store = (
            build_incident_response_store_from_env()
        )

    else:
        configured_incident_response_store = (
            InMemoryIncidentResponseStore()
        )

    if containment_expiry_store is not None:
        configured_containment_expiry_store = (
            containment_expiry_store
        )

    elif (
        default_investigation_store
        is not None
        or default_audit_store
        is not None
    ):
        configured_containment_expiry_store = (
            build_containment_expiry_store_from_env()
        )

    else:
        configured_containment_expiry_store = (
            InMemoryContainmentExpiryStore()
        )

    if target_operation_coordinator is not None:
        configured_target_coordinator = target_operation_coordinator
    elif isinstance(
        configured_containment_expiry_store,
        PostgresContainmentExpiryStore,
    ):
        configured_target_coordinator = PostgresTargetOperationCoordinator(
            configured_containment_expiry_store.database_url
        )
    else:
        # In-process only. The separate automatic runner refuses SQLite.
        configured_target_coordinator = InMemoryTargetOperationCoordinator()

    configured_wazuh_ingest_key = (
        wazuh_ingest_key if wazuh_ingest_key is not None else os.getenv("ATHENASEC_WAZUH_INGEST_KEY")
    )
    if console_only and not (
        isinstance(store, PostgresInvestigationStore)
        and os.getenv("ATHENASEC_CONSOLE_WAZUH_ENABLED", "false").strip().lower() == "true"
    ):
        configured_wazuh_ingest_key = None

    configured_autonomous_response_enabled = not console_only and (
        autonomous_response_enabled
        if autonomous_response_enabled is not None
        else _read_autonomous_response_enabled()
    )

    configured_response_mode = (
        normalize_response_mode(
            response_mode
            if response_mode is not None
            else os.getenv(
                "ATHENASEC_RESPONSE_MODE",
                "SUPERVISED",
            )
        )
    )

    configured_operator_identity_store = (
        operator_identity_store if operator_identity_store is not None
        else build_operator_identity_store_from_env()
    )
    configured_browser_auth_store = (
        browser_auth_store if browser_auth_store is not None
        else build_browser_auth_store_from_env()
    )

    configured_operator_control_key = (
        operator_control_key
        if operator_control_key is not None
        else os.getenv(
            "ATHENASEC_OPERATOR_CONTROL_KEY"
        )
    )

    if runtime_control_store is not None:
        configured_runtime_control_store = (
            runtime_control_store
        )

    elif (
        default_investigation_store
        is not None
        or default_audit_store
        is not None
    ):
        configured_runtime_control_store = (
            build_runtime_control_store_from_env()
        )

    else:
        configured_runtime_control_store = (
            InMemoryRuntimeControlStore()
        )

    runtime_controls = RuntimeControlManager(
        store=(
            configured_runtime_control_store
        ),
        initial_response_mode=(
            configured_response_mode
        ),
        initial_operator_execution_enabled=True,
    )

    # The old ResponseExecutor parameter is retained for source compatibility.
    # It must never authorize a Cortex action. Only the deterministic V2
    # structured response runtime may reach the Cortex executor.

    structured_cortex_runtime = None
    cortex_configuration_invalid = False
    if not console_only and any(
        adapter is None
        for adapter in (structured_action_executor, structured_action_verifier, structured_rollback_executor)
    ):
        try:
            structured_cortex_runtime = cortex_config.build_structured_cortex_runtime_from_env()
        except cortex_config.StructuredCortexConfigurationError:
            cortex_configuration_invalid = True
            logging.getLogger(__name__).warning(
                "Structured Cortex is unavailable. Review the responder and TLS configuration."
            )

    configured_structured_action_executor = (
        structured_action_executor
        if structured_action_executor
        is not None
        else (
            structured_cortex_runtime.executor
            if structured_cortex_runtime
            is not None
            else None
        )
    )

    configured_structured_rollback_executor = (
        structured_rollback_executor
        if structured_rollback_executor
        is not None
        else (
            structured_cortex_runtime
            .rollback_executor
            if structured_cortex_runtime
            is not None
            else None
        )
    )

    configured_structured_action_verifier = (
        structured_action_verifier
        if structured_action_verifier
        is not None
        else (
            structured_cortex_runtime.verifier
            if structured_cortex_runtime
            is not None
            else None
        )
    )

    structured_runtime_configured = any(
        component is not None
        for component in (
            configured_structured_action_executor,
            configured_structured_action_verifier,
            configured_structured_rollback_executor,
        )
    )

    def current_runtime_control():
        return (
            runtime_controls.snapshot()
        )

    def effective_execution_enabled():
        control = (
            current_runtime_control()
        )

        return (
            configured_autonomous_response_enabled
            and (
                control
                .operator_execution_enabled
            )
            and (
                control.response_mode
                != "SHADOW"
            )
        )

    def structured_runtime_reachable():
        control = (
            current_runtime_control()
        )

        return (
            structured_runtime_configured
            or (os.getenv('ATHENASEC_ENDPOINT_DISPATCH_ENABLED') == 'true'
                and os.getenv('ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED') == 'true')
            or control.response_mode
            == "SHADOW"
        )

    def save_audit_event(
        alert_id: str,
        event_type: str,
        message: str,
        details: dict[str, object],
    ) -> None:
        record = create_audit_record(
            alert_id=alert_id,
            event_type=event_type,
            message=message,
            details=details,
        )

        configured_audit_store.save(
            record
        )

    def save_incident_audit_event(
        *,
        incident_id: str,
        event_type: str,
        entity_type: str,
        entity_id: str,
        message: str,
        details: dict[str, object],
    ) -> None:
        record = (
            create_incident_audit_record(
                incident_id=incident_id,
                event_type=event_type,
                entity_type=entity_type,
                entity_id=entity_id,
                message=message,
                details=details,
            )
        )

        configured_audit_store.save_incident_event(
            record
        )

    from socket import gethostname

    firewall_hostname = gethostname()

    def block_origin(action):
        investigation = store.get_incident_investigation(action.investigation_id)
        if investigation is None or investigation.incident_id != action.incident_id:
            return None
        return store.get_incident_alert(investigation.primary_alert_id)

    def enrolled_audit(action, phase, details):
        from app.services.cortex.enrolled_runtime import STATUS_NOTE
        save_incident_audit_event(
            incident_id=action.incident_id, event_type=f"enrolled_endpoint_{phase}",
            entity_type="proposed_action", entity_id=action.proposed_action_id,
            message=STATUS_NOTE[phase], details=details,
        )

    enrolled_unavailable = "Enrolled Cortex is disabled."
    if not console_only:
        try:
            enrolled_runtime = build_enrolled_runtime(
                database_url=getattr(configured_incident_response_store, "database_url", None),
                lookup_origin=block_origin, audit=enrolled_audit,
            )
        except Exception as exc:
            reason = type(exc).__name__
            if isinstance(exc, KeyError) and exc.args and exc.args[0] in {
                "ATHENASEC_ENROLLED_RELAY_URL", "ATHENASEC_ENROLLED_RELAY_CA", "CORTEX_URL", "CORTEX_API_KEY"
            }:
                reason = f"missing environment setting {exc.args[0]}"
            elif isinstance(exc, PermissionError) and exc.args == ("backend signing-key access",):
                reason = "backend signing-key access"
            enrolled_unavailable = f"Enrolled Cortex startup validation failed ({reason})."
            logging.getLogger(__name__).error(enrolled_unavailable)

    def enrolled_protection(*, target_type, target):
        observation = configured_target_protection_registry.inspect(target_type=target_type, target=target)
        return bool(observation.protected_target or observation.allowlisted_target)

    @app.get("/health/enrolled-cortex")
    def enrolled_cortex_health(request: Request):
        if request.client is None or request.client.host not in {"127.0.0.1", "::1"}:
            raise HTTPException(status_code=404)
        mode = "inactive" if enrolled_runtime is None else (
            "commissioning" if enrolled_runtime.commissioning else "enabled"
        )
        return {"mode": mode}

    @app.post("/api/v1/enforcement/confirm")
    async def confirm_endpoint_policy(request: Request):
        import json
        from starlette.concurrency import run_in_threadpool
        from app.services.cortex.enrolled_policy_confirmation import confirm

        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > 16384:
                raise HTTPException(status_code=413, detail="Policy confirmation payload is too large.")
            data.extend(chunk)
        try:
            return await run_in_threadpool(
                confirm, json.loads(data), database_url=getattr(configured_incident_response_store, "database_url", None),
                runtime=enrolled_runtime, store=configured_incident_response_store, policy=action_policy_in_force,
                enabled=lambda: bool(enrolled_runtime and not enrolled_runtime.commissioning
                                     and effective_execution_enabled()),
                lookup_origin=block_origin, protected=enrolled_protection,
            )
        except Exception as exc:
            raise HTTPException(status_code=409, detail="No current exact authorization was confirmed.") from exc

    @app.post("/api/v1/enforcement/relay")
    async def enrolled_cortex_relay(request: Request):
        from starlette.concurrency import run_in_threadpool

        if enrolled_runtime is None:
            raise HTTPException(status_code=503, detail="Enrolled Cortex is inactive.")
        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > 16384:
                raise HTTPException(status_code=413, detail="Endpoint relay request is too large.")
            data.extend(chunk)
        try:
            await run_in_threadpool(enrolled_runtime.relay.dispatch, json.loads(data))
        except Exception as exc:
            raise HTTPException(status_code=403, detail="The exact enrolled operation was not acknowledged.") from exc
        return {"accepted": True}

    def scoped_block_denial(action, policy, origin):
        if action.action_type != "block_ip":
            return None
        try:
            target = canonical_containment(action.target, action.target_type)
        except ValueError:
            return "Invalid containment target."
        enrolled = action_binding_pin(action)
        is_range = action.target_type == "network"
        addresses = tuple(map(str, target)) if is_range else (str(target),)
        if any(technical_block_protection(value) for value in addresses):
            return "The target is protected by an infrastructure or address invariant."
        if any(ip_policy_match(policy, value) == "whitelist" for value in addresses):
            return "The target overlaps the IP whitelist."
        if (enrolled or is_range) and not policy.authorized_block_targets:
            return "Enrolled containment requires a published authorized scope."
        native_public_ip = native_public_block(origin, action, firewall_hostname)
        if policy.authorized_block_targets is None and not native_public_ip:
            return None
        if not all(block_target_in_scope(policy, value, native_public_ip=native_public_ip) for value in addresses):
            return "The target is outside the authorized enforcement scopes."
        if any(target_is_protected(value, policy.never_block) for value in addresses):
            return "The target overlaps the Never Block policy."
        try:
            if configured_target_protection_registry is None:
                return "Target protection could not be verified."
            observation = configured_target_protection_registry.inspect(target_type=action.target_type, target=action.target)
        except Exception:
            return "Target protection could not be verified."
        if observation.protected_target or observation.allowlisted_target:
            return "The IP is protected by the infrastructure registry."
        return None

    def run_structured_action_runtime(
        *,
        proposed_action,
        policy_decision,
        approval_id=None,
        pre_dispatch_check=None,
    ):
        control = (
            current_runtime_control()
        )

        try:
            active_policy = current_or_default(configured_action_policy_store)
            active_version = active_policy.version
        except ActionPolicySchemaNotReady:
            active_version = None
        if active_version is None or (policy_decision.action_policy_version or 0) != active_version:
            from app.services.response.structured_response_runtime import StructuredRuntimeOutcome
            save_incident_audit_event(
                incident_id=proposed_action.incident_id,
                event_type="structured_response_blocked",
                entity_type="proposed_action",
                entity_id=proposed_action.proposed_action_id,
                message="The action policy changed or could not be loaded. A current decision is required.",
                details={
                    "decision_policy_version": policy_decision.action_policy_version,
                    "active_policy_version": active_version,
                },
            )
            return StructuredRuntimeOutcome(outcome="blocked", dispatch_block_reason="Current action policy approval is required.")

        origin = block_origin(proposed_action) if proposed_action.action_type == "block_ip" else None
        scope_denial = scoped_block_denial(proposed_action, active_policy, origin)
        if scope_denial:
            from app.services.response.structured_response_runtime import StructuredRuntimeOutcome
            save_incident_audit_event(
                incident_id=proposed_action.incident_id,
                event_type="structured_response_blocked",
                entity_type="proposed_action",
                entity_id=proposed_action.proposed_action_id,
                message=scope_denial,
                details={"active_policy_version": active_version},
            )
            return StructuredRuntimeOutcome(outcome="blocked", dispatch_block_reason=scope_denial)

        if proposed_action.action_type == "block_ip":
            uses_local_cortex = (
                structured_cortex_runtime is not None
                and configured_structured_action_executor is structured_cortex_runtime.executor
            )
            binding_pin = action_binding_pin(proposed_action)
            if binding_pin or proposed_action.target_type == "network":
                try:
                    enrolled = load_enforcement_bindings().get(binding_pin) if isinstance(binding_pin, str) else None
                except (OSError, ValueError):
                    enrolled = None
                if (
                    not enrolled or not approval_id or policy_decision.outcome != "APPROVAL_REQUIRED"
                    or not origin or origin.source != "wazuh"
                    or not enrolled.matches(origin.metadata, proposed_action.target, proposed_action.target_type, firewall_hostname)
                ):
                    binding, binding_denial = None, "The saved enforcement route, source, target or approval is unavailable."
                else:
                    binding, binding_denial = {
                        "enforcement_id": enrolled.enforcement_id, "enforcement_location": enrolled.kind,
                        "observed_host": enrolled.host, "observation_id": origin.alert_id,
                    }, None
            else:
                binding, binding_denial = manager_input_binding(
                    origin, proposed_action.target, firewall_hostname,
                    local_executor=uses_local_cortex,
                )
            if binding_denial:
                from app.services.response.structured_response_runtime import StructuredRuntimeOutcome
                save_incident_audit_event(
                    incident_id=proposed_action.incident_id,
                    event_type="structured_response_blocked",
                    entity_type="proposed_action",
                    entity_id=proposed_action.proposed_action_id,
                    message=binding_denial,
                    details={"active_policy_version": active_policy.version},
                )
                return StructuredRuntimeOutcome(outcome="blocked", dispatch_block_reason=binding_denial)
            if binding:
                save_incident_audit_event(
                    incident_id=proposed_action.incident_id,
                    event_type="host_input_binding_confirmed",
                    entity_type="proposed_action",
                    entity_id=proposed_action.proposed_action_id,
                    message="The containment target matches its authorized Wazuh enforcement binding.",
                    details=binding,
                )

        if enrolled_runtime is not None and proposed_action.action_type in enrolled_actions:
            enrolled_origin = block_origin(proposed_action)
            if enrolled_runtime.asset(enrolled_origin) is not None:
                from app.services.cortex.enrolled_action_authorization import AccountLockPreflightRejected
                from app.services.response.structured_response_runtime import StructuredRuntimeOutcome
                if policy_decision.outcome == "APPROVAL_REQUIRED" and approval_id is None:
                    return StructuredRuntimeOutcome(outcome="awaiting_approval")
                try:
                    enrolled_runtime.submit(
                        action=proposed_action, decision=policy_decision, policy=active_policy, approval_id=approval_id,
                        control=control, enabled=effective_execution_enabled(),
                        response_store=configured_incident_response_store, origin=enrolled_origin,
                        protected=enrolled_protection, current_policy=action_policy_in_force,
                        current_control=lambda: (effective_execution_enabled(), current_runtime_control().response_mode),
                    )
                except AccountLockPreflightRejected as exc:
                    return StructuredRuntimeOutcome(outcome="blocked", dispatch_block_reason=str(exc))
                except Exception as exc:
                    logging.getLogger(__name__).warning("Enrolled response could not be confirmed: %s", type(exc).__name__)
                    persisted = enrolled_runtime.status(proposed_action)
                    return StructuredRuntimeOutcome(outcome="pending_verification" if persisted else "blocked")
                return StructuredRuntimeOutcome(outcome="pending_verification")

        # Explicit single-host lab dispatch; never represents execution or verification.
        # No impact on the deployed backend while the kill switch is false.
        if (
            proposed_action.action_type in ("kill_process", "quarantine_file")
            and os.getenv("ATHENASEC_ENDPOINT_DISPATCH_ENABLED") == "true"
            and os.getenv("ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED") == "true"
            and effective_execution_enabled()
            and policy_decision.outcome in ("AUTO_ALLOWED", "APPROVAL_REQUIRED")
            and (policy_decision.outcome == "AUTO_ALLOWED" or approval_id is not None)
        ):
            from app.services.response.lab_endpoint_bridge import dispatch_lab_endpoint_action
            from app.services.response.structured_response_runtime import StructuredRuntimeOutcome
            origin = block_origin(proposed_action)
            expected_host = os.getenv("ATHENASEC_ENDPOINT_LAB_HOSTNAME")
            metadata = origin.metadata if origin and origin.source == "wazuh" else {}
            if (not expected_host or metadata.get("agent_id") != "001"
                    or metadata.get("normalization_conflicts")
                    or metadata.get("agent_name") != expected_host
                    or metadata.get("event_hostname", expected_host) != expected_host
                    or policy_decision.outcome != "APPROVAL_REQUIRED" or not approval_id):
                save_incident_audit_event(
                    incident_id=proposed_action.incident_id, event_type="structured_response_blocked",
                    entity_type="proposed_action", entity_id=proposed_action.proposed_action_id,
                    message="Endpoint dispatch requires an exact approved action and matching enrolled lab host.",
                    details={"policy_decision_id": policy_decision.decision_id},
                )
                return StructuredRuntimeOutcome(outcome="blocked")
            pending = dispatch_lab_endpoint_action(
                store=configured_incident_response_store,
                action=proposed_action,
                decision=policy_decision,
                approval_id=approval_id,
                response_mode=control.response_mode,
                operator_execution_enabled=control.operator_execution_enabled,
                protection_registry=configured_target_protection_registry,
            )
            # Durable single-use dispatch reservation exists before this audit.
            save_incident_audit_event(
                incident_id=proposed_action.incident_id,
                event_type="endpoint_dispatched_unverified",
                entity_type="proposed_action",
                entity_id=proposed_action.proposed_action_id,
                message="Endpoint dispatch accepted; execution and verification NOT established.",
                details={
                    "agent_id": pending.agent_id,
                    "cortex_job_id": pending.cortex_job_id,
                    "policy_decision_id": policy_decision.decision_id,
                    "status": "DISPATCHED_UNVERIFIED",
                },
            )
            return StructuredRuntimeOutcome(outcome="pending_verification")

        outcome = (
            process_structured_response_action(
                store=(
                    configured_incident_response_store
                ),
                proposed_action=(
                    proposed_action
                ),
                policy_decision=(
                    policy_decision
                ),
                executor=(
                    configured_structured_action_executor
                ),
                verifier=(
                    configured_structured_action_verifier
                ),
                rollback_executor=(
                    configured_structured_rollback_executor
                ),
                autonomous_response_enabled=(
                    configured_autonomous_response_enabled
                    and (
                        control
                        .operator_execution_enabled
                    )
                ),
                target_protection_registry=(
                    configured_target_protection_registry
                ),
                containment_expiry_store=(
                    configured_containment_expiry_store
                ),
                target_coordinator=(
                    configured_target_coordinator
                ),
                response_mode=(
                    control.response_mode
                ),
                approval_id=approval_id,
                pre_dispatch_check=pre_dispatch_check,
            )
        )

        if outcome.outcome == "shadowed":
            save_incident_audit_event(
                incident_id=(
                    proposed_action.incident_id
                ),
                event_type=(
                    "structured_response_shadowed"
                ),
                entity_type=(
                    "proposed_action"
                ),
                entity_id=(
                    proposed_action
                    .proposed_action_id
                ),
                message=(
                    "Structured response was "
                    "evaluated in SHADOW mode "
                    "without Cortex execution."
                ),
                details={
                    "response_mode": (
                        control.response_mode
                    ),
                    "policy_decision_id": (
                        policy_decision
                        .decision_id
                    ),
                    "policy_outcome": (
                        policy_decision.outcome
                    ),
                },
            )

        execution = outcome.execution

        if (
            execution is not None
            and execution.response_action
            is not None
        ):
            response_action = (
                execution.response_action
            )

            save_incident_audit_event(
                incident_id=(
                    proposed_action.incident_id
                ),
                event_type=(
                    "structured_cortex_execution_"
                    + response_action.status
                ),
                entity_type="response_action",
                entity_id=(
                    response_action
                    .response_action_id
                ),
                message=(
                    "Structured Cortex "
                    "execution lifecycle "
                    "was recorded."
                ),
                details={
                    "proposed_action_id": (
                        proposed_action
                        .proposed_action_id
                    ),
                    "status": (
                        response_action.status
                    ),
                    "approval_id": (
                        response_action
                        .approval_id
                    ),
                },
            )

        if (
            execution is not None
            and execution.action_result
            is not None
        ):
            action_result = (
                execution.action_result
            )

            save_incident_audit_event(
                incident_id=(
                    proposed_action.incident_id
                ),
                event_type=(
                    "structured_cortex_result_recorded"
                ),
                entity_type="action_result",
                entity_id=(
                    action_result
                    .action_result_id
                ),
                message=(
                    "Structured Cortex "
                    "execution result "
                    "was persisted."
                ),
                details={
                    "status": (
                        action_result.status
                    ),
                },
            )

        if outcome.verification is not None:
            verification = (
                outcome.verification
            )

            save_incident_audit_event(
                incident_id=(
                    proposed_action.incident_id
                ),
                event_type=(
                    "action_verification_completed"
                ),
                entity_type="verification",
                entity_id=(
                    verification.verification_id
                ),
                message=(
                    "Post-action verification "
                    "was completed."
                ),
                details={
                    "status": (
                        verification.status
                    ),
                    "proposed_action_id": (
                        proposed_action
                        .proposed_action_id
                    ),
                },
            )

        if outcome.rollback is not None:
            rollback = outcome.rollback

            save_incident_audit_event(
                incident_id=(
                    proposed_action.incident_id
                ),
                event_type=(
                    "action_rollback_"
                    + rollback.status
                ),
                entity_type="rollback",
                entity_id=(
                    rollback.rollback_id
                ),
                message=(
                    "Structured response "
                    "rollback was recorded."
                ),
                details={
                    "status": rollback.status,
                    "rollback_action_type": (
                        rollback
                        .rollback_action_type
                    ),
                    "target": (
                        rollback.target
                    ),
                },
            )

        if outcome.outcome == "blocked" and outcome.execution is None and outcome.incident_case is not None:
            case = outcome.incident_case
            reason = outcome.dispatch_block_reason or (
                case.reason if case.policy_decision_id == policy_decision.decision_id
                else "Cortex dispatch was withheld during execution readiness checks."
            )
            save_incident_audit_event(
                incident_id=proposed_action.incident_id,
                event_type="structured_cortex_execution_blocked",
                entity_type="proposed_action",
                entity_id=proposed_action.proposed_action_id,
                message=reason,
                details={"policy_decision_id": policy_decision.decision_id, "attribution": "action"},
            )

        case = outcome.incident_case
        if case is None and outcome.outcome == "verified":
            case = ensure_structured_incident_case(
                store=configured_incident_response_store,
                incident_id=proposed_action.incident_id,
                investigation_id=proposed_action.investigation_id,
                policy_decision_id=policy_decision.decision_id,
                reason="A structured response executed and passed independent verification.",
                now=datetime.now(timezone.utc),
            )

        if case is not None:

            save_incident_audit_event(
                incident_id=(
                    case.incident_id
                ),
                event_type="case_created",
                entity_type="case",
                entity_id=case.case_id,
                message=(
                    "AthenaSec created "
                    "an incident case from "
                    "the structured response "
                    "runtime."
                ),
                details={
                    "policy_decision_id": (
                        case
                        .policy_decision_id
                    ),
                    "reason": case.reason,
                },
            )

        return outcome

    investigation_slots = BoundedSemaphore(4)
    workload_lock = Lock()
    workload_counters = {"active_investigations": 0, "investigations_started": 0,
                         "latest_graph_latency_ms": 0, "correlated_without_investigation": 0,
                         "processed_receipts": 0, "processing_failures": 0,
                         "latest_delivery_latency_ms": 0, "latest_processing_age_ms": 0}

    def run_investigation(
        alert: SecurityAlertInput,
        *,
        incident_id: str | None = None,
        ml_prediction: (
            AttackPrediction | None
        ) = None,
        ml_error: str | None = None,
        original_wazuh_event: dict[str, Any] | None = None,
        reassessment: bool = False,
        previous_investigation_id: str | None = None,
        revision_reason: str | None = None,
        incident_evidence: list[IncidentAlertRecord] | None = None,
        correlation_delivery_count: int | None = None,
    ) -> InvestigationResponse:
        initial_state = {
            "alert": alert,
            "status": "received",
        }

        if original_wazuh_event is not None and alert.source == "wazuh":
            initial_state["trusted_endpoint_origin"] = True
            if enrolled_runtime is not None:
                enrolled_asset = enrolled_runtime.asset(alert)
                if enrolled_asset is not None and enrolled_asset.manager_local:
                    try:
                        account_observation = manager_account_observation(
                            alert, enrolled_asset, getattr(store, "completed_manager_account_observations", None),
                        )
                        initial_state["manager_account_observation"] = account_observation
                        initial_state["manager_proposal_targets"] = enrolled_runtime.manager_proposal_targets(
                            alert, action_policy_in_force(), protected=enrolled_protection,
                            account_observation=account_observation,
                        )
                    except (OSError, TypeError, ValueError, PermissionError, psycopg.Error):
                        initial_state["manager_proposal_targets"] = {}

        investigation_id = None

        if incident_id is not None:
            investigation_id = (
                build_investigation_id(
                    incident_id=(
                        incident_id
                    ),
                    alert_id=(
                        alert.alert_id
                    ),
                )
            )

            initial_state[
                "incident_id"
            ] = incident_id

            initial_state[
                "investigation_id"
            ] = investigation_id

        if ml_prediction is not None:
            initial_state[
                "ml_prediction"
            ] = ml_prediction

        if ml_error is not None:
            initial_state[
                "ml_error"
            ] = ml_error

        if incident_evidence and (previous_investigation_id or correlation_delivery_count is not None):
            initial_state["correlated_evidence"] = incident_evidence
        if correlation_delivery_count is not None:
            initial_state["correlation_delivery_count"] = correlation_delivery_count

        if not investigation_slots.acquire(blocking=False):
            raise HTTPException(status_code=503, detail="Investigation capacity is occupied.",
                                headers={"Retry-After": "2"})
        started = monotonic()
        with workload_lock:
            workload_counters["active_investigations"] += 1
            workload_counters["investigations_started"] += 1
        try:
            result = graph.invoke(initial_state)
        except ModelUnavailable as exc:
            # The model is down: no analysis, so no response either. Say so plainly
            # (503) and leave a trace on the incident instead of a bare 500.
            if incident_id is not None:
                save_incident_audit_event(
                    incident_id=incident_id,
                    event_type="investigation_failed",
                    entity_type="alert",
                    entity_id=alert.alert_id,
                    message=(
                        "AthenaSec could not investigate this alert: "
                        "the AI model was unavailable."
                    ),
                    details={"reason": str(exc), "source": alert.source},
                )

            raise HTTPException(
                status_code=503,
                detail=(
                    f"{exc} Alert {alert.alert_id} was not investigated; "
                    "send it again once the model is running."
                ),
            ) from exc
        finally:
            with workload_lock:
                workload_counters["active_investigations"] -= 1
                workload_counters["latest_graph_latency_ms"] = round((monotonic() - started) * 1000)
            investigation_slots.release()

        investigation = InvestigationResponse(
            alert_id=result["alert"].alert_id,
            incident_id=incident_id,
            investigation_id=(
                result.get(
                    "investigation_id",
                    investigation_id,
                )
            ),
            source=result["alert"].source,
            original_wazuh_event=original_wazuh_event,
            alert_metadata=dict(
                result["alert"].metadata
            ),
            status=result["status"],
            investigated_at=datetime.now(timezone.utc),
            normalized_event=(
                result["normalized_event"]
            ),
            ml_prediction=result.get(
                "ml_prediction",
                ml_prediction,
            ),
            ml_error=result.get(
                "ml_error",
                ml_error,
            ),
            misp_enrichment=result.get(
                "misp_enrichment"
            ),
            misp_error=result.get(
                "misp_error"
            ),
            analysis=result["analysis"],
            evidence_records=(
                result["evidence_records"]
            ),
            evidence_sufficiency=(
                result.get(
                    "evidence_sufficiency"
                )
            ),
            analysis_verification=(
                result.get(
                    "analysis_verification"
                )
            ),
            response_proposal=(
                result.get(
                    "response_proposal"
                )
            ),
            response_proposal_error=result.get("response_proposal_error"),
            proposed_actions=(
                result.get(
                    "proposed_actions",
                    [],
                )
            ),
            action_risk_assessments=(
                result.get(
                    "action_risk_assessments",
                    [],
                )
            ),
            action_policy_decisions=(
                result.get(
                    "action_policy_decisions",
                    [],
                )
            ),
            approval_requests=(
                result.get(
                    "approval_requests",
                    [],
                )
            ),
            investigation_budget_exhausted=(
                result.get(
                    "investigation_budget_exhausted",
                    False,
                )
            ),
            investigation_trace=(
                result.get(
                    "investigation_trace",
                    [],
                )
            ),
            risk_assessment=(
                result["risk_assessment"]
            ),
            policy_decision=(
                result["policy_decision"]
            ),
            response_plan=(
                result["response_plan"]
            ),
            investigation_iteration=(
                result.get(
                    "investigation_iteration",
                    0,
                )
            ),
        )

        investigation = (
            apply_structured_action_policy(
                investigation
            )
        )

        lifecycle_record = (
            persist_investigation_lifecycle(
                store=store,
                investigation=investigation,
                previous_investigation_id=previous_investigation_id,
                revision_reason=revision_reason,
                correlation_delivery_count=correlation_delivery_count,
                evidence_alert_ids=(
                    sorted(record.alert_id for record in incident_evidence)
                    if incident_evidence is not None else None
                ),
            )
        )

        if lifecycle_record is not None:
            investigation = (
                investigation.model_copy(
                    update={
                        "investigation_id": (
                            lifecycle_record
                            .investigation_id
                        ),
                    }
                )
            )

        response_risk_lifecycle = (
            persist_response_risk_lifecycle(
                store=(
                    configured_incident_response_store
                ),
                investigation=investigation,
            )
        )

        automatic_block_hold = (
            "The structured plan requires review of other proposed actions."
            if any(decision.outcome != "AUTO_ALLOWED" for decision in investigation.action_policy_decisions)
            else None
        )
        persist_action_policy_lifecycle(
            store=configured_incident_response_store,
            investigation=investigation,
            automatic_block_hold=automatic_block_hold,
        )

        store.save(investigation)
        if isinstance(configured_incident_response_store, PostgresIncidentResponseStore) and any(
            action.action_type == "block_ip" for action in investigation.proposed_actions
        ):
            automatic_response_worker.notify()

        if (
            response_risk_lifecycle
            is not None
        ):
            incident_risk = (
                response_risk_lifecycle
                .incident_risk
            )

            save_incident_audit_event(
                incident_id=(
                    incident_risk.incident_id
                ),
                event_type=(
                    "incident_risk_assessed"
                ),
                entity_type=(
                    "incident_risk"
                ),
                entity_id=(
                    incident_risk
                    .risk_assessment_id
                ),
                message=(
                    "Deterministic incident "
                    "risk was persisted."
                ),
                details={
                    "score": (
                        incident_risk.score
                    ),
                    "band": (
                        incident_risk.band
                    ),
                },
            )

            for proposed_action in (
                response_risk_lifecycle
                .proposed_actions
            ):
                save_incident_audit_event(
                    incident_id=(
                        proposed_action
                        .incident_id
                    ),
                    event_type=(
                        "response_action_proposed"
                    ),
                    entity_type=(
                        "proposed_action"
                    ),
                    entity_id=(
                        proposed_action
                        .proposed_action_id
                    ),
                    message=(
                        "Structured response "
                        "action was proposed."
                    ),
                    details={
                        "action_type": (
                            proposed_action
                            .action_type
                        ),
                        "target_type": (
                            proposed_action
                            .target_type
                        ),
                        "target": (
                            proposed_action
                            .target
                        ),
                        "reversible": (
                            proposed_action
                            .reversible
                        ),
                    },
                )

            for action_risk in (
                response_risk_lifecycle
                .action_risks
            ):
                save_incident_audit_event(
                    incident_id=(
                        investigation
                        .incident_id
                    ),
                    event_type=(
                        "action_risk_assessed"
                    ),
                    entity_type=(
                        "action_risk"
                    ),
                    entity_id=(
                        action_risk
                        .action_risk_id
                    ),
                    message=(
                        "Deterministic action "
                        "risk was assessed."
                    ),
                    details={
                        "proposed_action_id": (
                            action_risk
                            .proposed_action_id
                        ),
                        "score": (
                            action_risk.score
                        ),
                        "band": (
                            action_risk.band
                        ),
                        "blast_radius": (
                            action_risk
                            .blast_radius
                        ),
                        "requires_approval": (
                            action_risk
                            .requires_approval
                        ),
                    },
                )

        if (
            lifecycle_record is not None
            and (
                investigation
                .analysis_verification
                is not None
            )
        ):
            save_incident_audit_event(
                incident_id=(
                    lifecycle_record
                    .incident_id
                ),
                event_type=(
                    "investigation_completed"
                ),
                entity_type=(
                    "investigation"
                ),
                entity_id=(
                    lifecycle_record
                    .investigation_id
                ),
                message=(
                    "Agentic investigation "
                    "lifecycle was completed "
                    "and persisted."
                ),
                details={
                    "primary_alert_id": (
                        lifecycle_record
                        .primary_alert_id
                    ),
                    "iteration_count": (
                        lifecycle_record
                        .iteration_count
                    ),
                    "budget_exhausted": (
                        lifecycle_record
                        .budget_exhausted
                    ),
                    "evidence_sufficient": (
                        lifecycle_record
                        .evidence_sufficient
                    ),
                    "analysis_verified": (
                        lifecycle_record
                        .analysis_verified
                    ),
                    "step_count": len(
                        investigation
                        .investigation_trace
                    ),
                    "evidence_count": len(
                        investigation
                        .evidence_records
                    ),
                },
            )

        save_audit_event(
            alert_id=investigation.alert_id,
            event_type="investigation_created",
            message=(
                "Investigation was created."
            ),
            details={
                "source": investigation.source,
                "classification": (
                    investigation
                    .analysis
                    .classification
                ),
                "risk_score": (
                    investigation
                    .risk_assessment
                    .score
                ),
            },
        )

        if (
            investigation.ml_prediction
            is not None
            and investigation.ml_error
            is None
        ):
            save_audit_event(
                alert_id=investigation.alert_id,
                event_type=(
                    "ml_classification_completed"
                ),
                message=(
                    "ML classification completed."
                ),
                details={
                    "classification": (
                        investigation
                        .ml_prediction
                        .classification
                    ),
                    "confidence": (
                        investigation
                        .ml_prediction
                        .confidence
                    ),
                    "model_version": (
                        investigation
                        .ml_prediction
                        .model_version
                    ),
                },
            )

        elif investigation.ml_error is not None:
            save_audit_event(
                alert_id=investigation.alert_id,
                event_type=(
                    "ml_classification_failed"
                ),
                message=(
                    "ML classification failed."
                ),
                details={
                    "error": investigation.ml_error,
                    "classification": (
                        investigation
                        .ml_prediction
                        .classification
                        if (
                            investigation
                            .ml_prediction
                            is not None
                        )
                        else "unknown"
                    ),
                    "confidence": (
                        investigation
                        .ml_prediction
                        .confidence
                        if (
                            investigation
                            .ml_prediction
                            is not None
                        )
                        else 0.0
                    ),
                    "model_version": (
                        investigation
                        .ml_prediction
                        .model_version
                        if (
                            investigation
                            .ml_prediction
                            is not None
                        )
                        else "unavailable"
                    ),
                },
            )


        if investigation.misp_error is not None:
            queried_indicators = []

            if (
                investigation.misp_enrichment
                is not None
            ):
                queried_indicators = (
                    investigation
                    .misp_enrichment
                    .queried_indicators
                )

            save_audit_event(
                alert_id=investigation.alert_id,
                event_type=(
                    "misp_enrichment_failed"
                ),
                message=(
                    "MISP enrichment failed."
                ),
                details={
                    "error": (
                        investigation.misp_error
                    ),
                    "queried_indicators": (
                        queried_indicators
                    ),
                },
            )

        elif (
            investigation.misp_enrichment
            is not None
        ):
            save_audit_event(
                alert_id=investigation.alert_id,
                event_type=(
                    "misp_enrichment_completed"
                ),
                message=(
                    "MISP enrichment completed."
                ),
                details={
                    "queried_indicators": (
                        investigation
                        .misp_enrichment
                        .queried_indicators
                    ),
                    "match_count": len(
                        investigation
                        .misp_enrichment
                        .matches
                    ),
                },
            )


        save_audit_event(
            alert_id=investigation.alert_id,
            event_type="policy_evaluated",
            message=(
                "Autonomous response policy "
                "was evaluated."
            ),
            details={
                "policy_id": (
                    investigation
                    .policy_decision
                    .policy_id
                ),
                "matched": (
                    investigation
                    .policy_decision
                    .matched
                ),
                "response_allowed": (
                    investigation
                    .policy_decision
                    .response_allowed
                ),
            },
        )

        if (
            investigation.response_proposal
            is not None
        ):
            structured_outcome = (
                process_structured_policy_outcomes(
                    investigation=investigation,
                    store=(
                        configured_incident_response_store
                    ),
                )
            )

            # Persist an internal case when verification blocked
            # every structured proposal. Never execute an action.
            if (
                structured_outcome["outcome"] == "no_action"
                and investigation.response_plan.status == "create_case"
            ):
                case = create_case_record(investigation)
                store.save_case(case)

                save_audit_event(
                    alert_id=investigation.alert_id,
                    event_type="case_created",
                    message="Internal case created after response denial.",
                    details={
                        "case_id": case.case_id,
                        "reason": case.reason,
                        "fallback_reason": "unverified_no_action",
                    },
                )

                if investigation.incident_id is not None:
                    save_incident_audit_event(
                        incident_id=investigation.incident_id,
                        event_type="case_created",
                        entity_type="case",
                        entity_id=case.case_id,
                        message="Internal case created for denied response.",
                        details={
                            "reason": case.reason,
                            "fallback_reason": "unverified_no_action",
                        },
                    )

            if (
                investigation.incident_id
                is not None
            ):
                for decision in (
                    investigation
                    .action_policy_decisions
                ):
                    save_incident_audit_event(
                        incident_id=(
                            investigation
                            .incident_id
                        ),
                        event_type=(
                            "action_policy_evaluated"
                        ),
                        entity_type=(
                            "policy_decision"
                        ),
                        entity_id=(
                            decision.decision_id
                        ),
                        message=(
                            "Deterministic action "
                            "policy was evaluated."
                        ),
                        details={
                            "proposed_action_id": (
                                decision
                                .proposed_action_id
                            ),
                            "policy_id": (
                                decision.policy_id
                            ),
                            "outcome": (
                                decision.outcome
                            ),
                        },
                    )

                for approval in (
                    investigation
                    .approval_requests
                ):
                    save_incident_audit_event(
                        incident_id=(
                            investigation
                            .incident_id
                        ),
                        event_type=(
                            "approval_requested"
                        ),
                        entity_type=(
                            "approval_request"
                        ),
                        entity_id=(
                            approval.approval_id
                        ),
                        message=(
                            "Human approval was "
                            "requested for an exact "
                            "structured response "
                            "action."
                        ),
                        details={
                            "proposed_action_id": (
                                approval
                                .proposed_action_id
                            ),
                            "action_fingerprint": (
                                approval
                                .action_fingerprint
                            ),
                            "status": (
                                approval.status
                            ),
                            "expires_at": (
                                approval
                                .expires_at
                                .isoformat()
                                if (
                                    approval
                                    .expires_at
                                    is not None
                                )
                                else None
                            ),
                        },
                    )

                if (
                    structured_outcome[
                        "outcome"
                    ]
                    == "case_created"
                ):
                    case = (
                        structured_outcome[
                            "case"
                        ]
                    )

                    save_incident_audit_event(
                        incident_id=(
                            investigation
                            .incident_id
                        ),
                        event_type=(
                            "case_created"
                        ),
                        entity_type="case",
                        entity_id=(
                            case.case_id
                        ),
                        message=(
                            "AthenaSec opened an incident case for a denied "
                            "action or unverified malicious investigation."
                        ),
                        details={
                            "policy_decision_id": (
                                case
                                .policy_decision_id
                            ),
                            "reason": (
                                case.reason
                            ),
                        },
                    )

            if (
                structured_outcome[
                    "outcome"
                ]
                == "auto_allowed"
                and structured_runtime_reachable()
            ):
                actions_by_id = {
                    action.proposed_action_id: (
                        action
                    )
                    for action
                    in investigation
                    .proposed_actions
                }

                for decision in (
                    investigation
                    .action_policy_decisions
                ):
                    if (
                        decision.outcome
                        != "AUTO_ALLOWED"
                    ):
                        continue

                    proposed_action = (
                        actions_by_id.get(
                            decision
                            .proposed_action_id
                        )
                    )

                    if proposed_action is None:
                        raise ValueError(
                            "Structured policy "
                            "decision references "
                            "a missing proposed "
                            "action."
                        )

                    if (proposed_action.action_type == "block_ip"
                            and isinstance(configured_incident_response_store, PostgresIncidentResponseStore)):
                        # The Cortex recovery worker consumes newly persisted work.
                        continue

                    if reassessment:
                        save_incident_audit_event(
                            incident_id=proposed_action.incident_id,
                            event_type="structured_response_blocked",
                            entity_type="proposed_action",
                            entity_id=proposed_action.proposed_action_id,
                            message="Automatic dispatch withheld for an investigation reassessment.",
                            details={"policy_decision_id": decision.decision_id},
                        )
                        continue

                    run_structured_action_runtime(
                        proposed_action=(
                            proposed_action
                        ),
                        policy_decision=(
                            decision
                        ),
                    )

        elif (
            investigation.response_plan.status
            in {
                "create_case",
                "ready_for_execution",
            }
        ):
            case_investigation = investigation

            if (
                investigation.response_plan.status
                == "ready_for_execution"
            ):
                control = current_runtime_control()
                save_audit_event(
                    alert_id=investigation.alert_id,
                    event_type="legacy_response_blocked",
                    message=(
                        "Legacy response was not executed: an exact V2 "
                        "deterministic action policy decision is required."
                    ),
                    details={
                        "legacy_policy_id": investigation.policy_decision.policy_id,
                        "requested_actions": list(investigation.response_plan.actions),
                        "response_mode": control.response_mode,
                        "reason": "v2_action_policy_required",
                    },
                )
                fallback_plan = (
                    investigation
                    .response_plan
                    .model_copy(
                        update={
                            "response_allowed": False,
                            "actions": [],
                            "status": "create_case",
                            "reason": (
                                "Legacy response denied: "
                                "deterministic V2 policy, "
                                "independent verification, and "
                                "containment expiry are required."
                            ),
                        }
                    )
                )

                case_investigation = (
                    investigation.model_copy(
                        update={
                            "response_plan": (
                                fallback_plan
                            )
                        }
                    )
                )

            case = create_case_record(
                case_investigation
            )

            store.save_case(
                case
            )

            save_audit_event(
                alert_id=investigation.alert_id,
                event_type="case_created",
                message=(
                    "Case was created "
                    "automatically."
                ),
                details={
                    "case_id": case.case_id,
                    "policy_id": (
                        case.policy_id
                    ),
                    "risk_score": (
                        case.risk_score
                    ),
                    "fallback_reason": (
                        "v2_policy_required"
                        if (
                            investigation
                            .response_plan
                            .status
                            == "ready_for_execution"
                        )
                        else "policy_case"
                    ),
                },
            )
        return investigation

    def run_benign_wazuh_investigation(
        *,
        alert: SecurityAlertInput,
        prediction: AttackPrediction,
        original_wazuh_event: dict[str, Any] | None = None,
    ) -> InvestigationResponse:
        investigation = (
            build_benign_investigation(
                alert=alert,
                prediction=prediction,
            )
        )

        investigation = investigation.model_copy(update={"original_wazuh_event": original_wazuh_event})
        store.save(
            investigation
        )

        save_audit_event(
            alert_id=alert.alert_id,
            event_type=(
                "investigation_created"
            ),
            message=(
                "Benign investigation "
                "record was created."
            ),
            details={
                "source": alert.source,
                "classification": "benign",
                "risk_score": 0,
            },
        )

        save_audit_event(
            alert_id=alert.alert_id,
            event_type=(
                "ml_classification_completed"
            ),
            message=(
                "ML classification completed."
            ),
            details={
                "classification": (
                    prediction.classification
                ),
                "confidence": (
                    prediction.confidence
                ),
                "model_version": (
                    prediction.model_version
                ),
            },
        )

        save_audit_event(
            alert_id=alert.alert_id,
            event_type="policy_evaluated",
            message=(
                "Benign no-action policy "
                "was evaluated."
            ),
            details={
                "policy_id": (
                    "POL-BENIGN-NO-ACTION"
                ),
                "matched": True,
                "response_allowed": False,
            },
        )

        return investigation

    def temporary_ip_capability(control):
        adapters = {
            "dispatch_adapter": configured_structured_action_executor is not None,
            "verification_adapter": configured_structured_action_verifier is not None,
            "rollback_adapter": configured_structured_rollback_executor is not None,
        }
        restrictions = []
        if console_only:
            restrictions.append("console_profile")
        elif not configured_autonomous_response_enabled:
            restrictions.append("execution_flag_disabled")
        if not control.operator_execution_enabled:
            restrictions.append("operator_execution_disabled")
        if control.response_mode == "SHADOW":
            restrictions.append("shadow_mode")
        execution_disabled = bool(restrictions)
        if cortex_configuration_invalid:
            restrictions.append("adapter_configuration_invalid")
        if not all(adapters.values()):
            restrictions.append("incomplete_adapters")
        return {
            "execution_disabled": execution_disabled,
            **adapters,
            "approval_required": True,
            "ready_for_policy_evaluation": not restrictions,
            "restrictions": restrictions,
        }

    def build_runtime_status():
        control = current_runtime_control()
        capability = temporary_ip_capability(control)
        return {
            "response_mode": control.response_mode,
            "autonomous_response_enabled": configured_autonomous_response_enabled,
            "operator_execution_enabled": control.operator_execution_enabled,
            "effective_execution_enabled": not capability["execution_disabled"],
            "structured_runtime_configured": structured_runtime_configured,
            "cortex_execution_possible": capability["ready_for_policy_evaluation"],
            "control_version": control.version,
            "browser_stop_available": True,
            "cortex_execution_restrictions": capability["restrictions"],
        }

    def require_operator_control_key(
        provided_key,
    ):
        if not configured_operator_control_key:
            raise HTTPException(
                status_code=503,
                detail=(
                    "AthenaSec operator "
                    "controls are not configured."
                ),
            )

        if not secrets.compare_digest(
            provided_key or "",
            configured_operator_control_key,
        ):
            raise HTTPException(
                status_code=401,
                detail=(
                    "Invalid AthenaSec "
                    "operator control key."
                ),
            )

    def require_web_session(request: Request, csrf: str | None = None):
        if configured_browser_auth_store is None:
            raise HTTPException(status_code=503, detail="Browser authentication unavailable.")
        session = request.cookies.get(SESSION_COOKIE_NAME)
        principal = configured_browser_auth_store.resolve_session(session)
        if principal is None:
            raise HTTPException(status_code=401, detail="Authenticated session required.")
        # A temporary password allows only choosing a new one (and signing out)
        if getattr(principal, "must_change_password", False) and request.url.path not in PASSWORD_CHANGE_PATHS:
            raise HTTPException(status_code=403, detail="Choose a new password before continuing.")
        if (getattr(principal, "mfa_setup_required", False)
                and not getattr(principal, "must_change_password", False)
                and request.url.path not in MFA_SETUP_PATHS):
            raise HTTPException(status_code=403, detail="Set up two-factor sign-in before continuing.")
        if csrf is not None and not secrets.compare_digest(
            csrf, principal.csrf_token
        ):
            raise HTTPException(status_code=403, detail="Invalid CSRF token.")
        return principal

    def require_approval_identity(authorization, *, allow_decision=False,
                                  request: Request | None = None, csrf: str | None = None):
        # Browser sessions use httpOnly cookies and mandatory CSRF on mutations.
        if request is not None and SESSION_COOKIE_NAME in request.cookies:
            principal = require_web_session(request)
            if allow_decision and (
                not csrf or not secrets.compare_digest(csrf, principal.csrf_token)
            ):
                raise HTTPException(status_code=403, detail="CSRF token required.")
            if allow_decision and not principal.can_decide_approvals:
                raise HTTPException(status_code=403, detail="Approver permission required.")
            if not principal.can_read_approvals:
                raise HTTPException(status_code=403, detail="Approval-read permission required.")
            return principal
        # Keep M8's individually provisioned bearer tokens for non-browser access.
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Human authentication required.")
        if configured_operator_identity_store is None:
            raise HTTPException(status_code=503, detail="Human identity store is unavailable.")
        token = authorization[7:]
        if not token or token.strip() != token:
            raise HTTPException(status_code=401, detail="Invalid operator credential.")
        identity = configured_operator_identity_store.resolve(token)
        if identity is None:
            raise HTTPException(status_code=401, detail="Invalid or expired operator credential.")
        if allow_decision and not identity.can_decide_approvals:
            raise HTTPException(status_code=403, detail="Approver permission required.")
        if not identity.can_read_approvals:
            raise HTTPException(status_code=403, detail="Approval-read permission required.")
        return identity

    def authorize_legacy_investigation(request: Request, authorization: str | None = Header(default=None)):
        if require_investigation_auth:
            require_approval_identity(authorization, request=request)

    @app.post("/api/v1/auth/login")
    def browser_login(payload: BrowserLoginRequest, response: Response):
        if configured_browser_auth_store is None:
            raise HTTPException(status_code=503, detail="Browser authentication unavailable.")
        try:
            challenge = configured_browser_auth_store.begin_login(
                payload.email, payload.password
            )
        except InvalidCredentials as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        response.headers["Cache-Control"] = "no-store"
        # A new account has no authenticator yet: a short setup session instead of a code step
        start_setup = getattr(configured_browser_auth_store, "start_setup_session", None)
        setup = start_setup(challenge) if start_setup else None
        if setup:
            session, principal = setup
            set_session_cookie(response, session, max_age=30 * 60)
            return signed_in(principal)
        return {"challenge": challenge}

    @app.post("/api/v1/auth/mfa")
    def browser_mfa(payload: BrowserMfaRequest, response: Response):
        if configured_browser_auth_store is None:
            raise HTTPException(status_code=503, detail="Browser authentication unavailable.")
        try:
            session, principal = configured_browser_auth_store.complete_mfa(
                payload.challenge, payload.code
            )
        except InvalidCredentials as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        set_session_cookie(response, session)
        response.headers["Cache-Control"] = "no-store"
        return signed_in(principal)

    def set_session_cookie(response: Response, session: str, *, max_age: int = 8 * 3600) -> None:
        response.set_cookie(
            SESSION_COOKIE_NAME, session, httponly=True,
            secure=os.getenv("ATHENASEC_COOKIE_SECURE", "true").strip().lower()
                   not in {"false", "0", "no"},
            samesite="strict", path="/", max_age=max_age,
        )

    def signed_in(principal):
        return {
            "user": principal.public_user(),
            "csrf_token": principal.csrf_token,
            "must_change_password": bool(getattr(principal, "must_change_password", False)),
            "mfa_setup_required": bool(getattr(principal, "mfa_setup_required", False)),
        }

    @app.post("/api/v1/me/mfa/setup")
    def begin_my_mfa_setup(request: Request, response: Response,
                           x_athenasec_csrf: str | None = Header(default=None)):
        principal = require_self(request, x_athenasec_csrf)
        if not getattr(principal, "mfa_setup_required", False):
            raise HTTPException(status_code=409, detail="Two-factor sign-in is already set up.")
        try:
            uri = configured_browser_auth_store.begin_mfa_setup(principal.operator_id)
        except InvalidCredentials as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        response.headers["Cache-Control"] = "no-store"
        return {"totp_uri": uri}

    @app.post("/api/v1/me/mfa/confirm")
    def confirm_my_mfa_setup(payload: BrowserMfaSetupConfirmRequest, request: Request,
                             response: Response,
                             x_athenasec_csrf: str | None = Header(default=None)):
        principal = require_self(request, x_athenasec_csrf)
        if not getattr(principal, "mfa_setup_required", False):
            raise HTTPException(status_code=409, detail="Two-factor sign-in is already set up.")
        try:
            session, new_principal = configured_browser_auth_store.confirm_mfa_setup(
                principal.operator_id, payload.code, request.cookies.get(SESSION_COOKIE_NAME))
        except InvalidCredentials as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        set_session_cookie(response, session)
        response.headers["Cache-Control"] = "no-store"
        record_operator_event(new_principal, category="user", action="mfa_setup",
                              target=new_principal.operator_id, event_type="mfa_enrolled", detail={})
        return signed_in(new_principal)

    @app.get("/api/v1/auth/me")
    def browser_me(request: Request, response: Response):
        principal = require_web_session(request)
        response.headers["Cache-Control"] = "no-store"
        return signed_in(principal)

    @app.post("/api/v1/auth/logout")
    def browser_logout(request: Request, response: Response,
                       x_athenasec_csrf: str | None = Header(default=None)):
        principal = require_web_session(request)
        if not x_athenasec_csrf or not secrets.compare_digest(
            x_athenasec_csrf, principal.csrf_token
        ):
            raise HTTPException(status_code=403, detail="CSRF token required.")
        configured_browser_auth_store.revoke_session(
            request.cookies[SESSION_COOKIE_NAME]
        )
        response.delete_cookie(SESSION_COOKIE_NAME, path="/")
        response.headers["Cache-Control"] = "no-store"
        return {"status": "logged_out"}

    def require_admin(request: Request):
        principal = require_web_session(request)
        if principal.role != "Administrator":
            raise HTTPException(status_code=403, detail="Administrator permission required.")
        return principal

    def user_directory(request: Request, response: Response, operation):
        require_admin(request)
        response.headers["Cache-Control"] = "no-store"
        store = configured_browser_auth_store
        if not hasattr(store, "list_users"):
            raise HTTPException(status_code=503, detail="User directory unavailable.")
        try:
            return operation(store)
        except UsersSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="User directory schema is not migrated. Run alembic upgrade head.",
            ) from exc

    @app.get("/api/v1/users", response_model=UserListResponse)
    def list_users(
        request: Request,
        response: Response,
        role: UserRole | None = None,
        active: bool | None = None,
        q: str | None = Query(default=None, max_length=200),
        limit: int = Query(default=DEFAULT_LIST_LIMIT, ge=1, le=MAX_LIST_LIMIT),
        cursor: str | None = None,
    ) -> UserListResponse:
        entries = user_directory(
            request, response,
            lambda store: store.list_users(role=role, active=active, q=q),
        )
        try:
            page, next_cursor = paginate(
                entries,
                sort_key=lambda entry: entry.created_at,
                id_key=lambda entry: entry.user_id,
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return UserListResponse(total=len(entries), items=page, next_cursor=next_cursor)

    @app.get("/api/v1/users/{user_id}", response_model=UserRecord)
    def get_user(user_id: str, request: Request, response: Response) -> UserRecord:
        user = user_directory(request, response, lambda store: store.get_user(user_id))
        if user is None:
            raise HTTPException(status_code=404, detail=f"User {user_id} was not found.")
        return user

    # ----- User administration (admin + CSRF; every change audited) -----

    def user_admin(request: Request, response: Response, csrf: str | None):
        principal = require_admin(request)

        if not csrf or not secrets.compare_digest(csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")

        response.headers["Cache-Control"] = "no-store"
        store = configured_browser_auth_store

        if not hasattr(store, "create_user"):
            raise HTTPException(status_code=503, detail="User administration unavailable.")

        return principal, store

    def user_write(operation):
        try:
            return operation()
        except UserConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except UsersSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="User directory schema is not migrated. Run alembic upgrade head.",
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    def existing_user(store, user_id):
        user = user_write(lambda: store.get_user(user_id))

        if user is None:
            raise HTTPException(status_code=404, detail=f"User {user_id} was not found.")

        return user

    def keeps_an_administrator(store, user, *, demoting=False, removing=False):
        # The last active administrator cannot be removed, suspended or demoted
        if user.role != "Administrator" or not user.active or not (demoting or removing):
            return
        admins = user_write(lambda: store.list_users(role="Administrator", active=True))
        if len(admins) <= 1:
            raise HTTPException(status_code=409, detail="AthenaSec needs at least one active administrator.")

    def record_user_event(principal, *, action, target, event_type, detail):
        record_operator_event(principal, category="user", action=action, target=target,
                              event_type=event_type, detail=detail)

    @app.post("/api/v1/users", response_model=UserCredentialsResponse, status_code=201)
    def create_user(
        payload: UserWriteRequest,
        request: Request,
        response: Response,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> UserCredentialsResponse:
        principal, store = user_admin(request, response, x_athenasec_csrf)
        user, password, uri = user_write(lambda: store.create_user(
            name=payload.name, email=payload.email, role=payload.role,
            department=payload.department, phone=payload.phone,
        ))
        record_user_event(principal, action="create", target=user.user_id, event_type="user_created",
                          detail={"email": user.email, "role": user.role})

        return UserCredentialsResponse(user=user, temporary_password=password, totp_uri=uri)

    @app.put("/api/v1/users/{user_id}", response_model=UserRecord)
    def update_user(
        user_id: str,
        payload: UserWriteRequest,
        request: Request,
        response: Response,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> UserRecord:
        principal, store = user_admin(request, response, x_athenasec_csrf)
        before = existing_user(store, user_id)

        if user_id == principal.operator_id and payload.role != before.role:
            raise HTTPException(status_code=409, detail="You cannot change your own role.")

        keeps_an_administrator(store, before, demoting=payload.role != "Administrator")
        after = user_write(lambda: store.update_user(
            user_id, name=payload.name, email=payload.email, role=payload.role,
            department=payload.department, phone=payload.phone,
        ))
        changed = {
            field: {"from": getattr(before, field), "to": getattr(after, field)}
            for field in ("name", "email", "role", "department", "phone")
            if getattr(before, field) != getattr(after, field)
        }
        if changed:
            record_user_event(principal, action="update", target=user_id, event_type="user_updated",
                              detail=changed)

        return after

    @app.post("/api/v1/users/{user_id}/status", response_model=UserRecord)
    def change_user_status(
        user_id: str,
        payload: UserStatusRequest,
        request: Request,
        response: Response,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> UserRecord:
        principal, store = user_admin(request, response, x_athenasec_csrf)
        before = existing_user(store, user_id)

        if user_id == principal.operator_id:
            raise HTTPException(status_code=409, detail="You cannot suspend your own account.")

        if before.active != payload.active:
            if not payload.active:
                keeps_an_administrator(store, before, removing=True)
                user_write(lambda: store.disable_user(user_id))
            else:
                user_write(lambda: store.enable_user(user_id))
            record_user_event(
                principal, action="enable" if payload.active else "disable", target=user_id,
                event_type="user_enabled" if payload.active else "user_disabled",
                detail={"active": payload.active},
            )

        return existing_user(store, user_id)

    @app.delete("/api/v1/users/{user_id}", status_code=204)
    def delete_user(
        user_id: str,
        request: Request,
        response: Response,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> Response:
        principal, store = user_admin(request, response, x_athenasec_csrf)
        before = existing_user(store, user_id)

        if user_id == principal.operator_id:
            raise HTTPException(status_code=409, detail="You cannot delete your own account.")

        keeps_an_administrator(store, before, removing=True)
        user_write(lambda: store.delete_user(user_id))
        record_user_event(principal, action="delete", target=user_id, event_type="user_deleted",
                          detail={"email": before.email, "role": before.role})

        return Response(status_code=204)

    @app.post("/api/v1/users/{user_id}/reset-mfa", response_model=MfaResetResponse)
    def reset_user_mfa(
        user_id: str,
        request: Request,
        response: Response,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> MfaResetResponse:
        # Lost phone: a new authenticator secret; the old app stops working and they are signed out
        principal, store = user_admin(request, response, x_athenasec_csrf)

        if not hasattr(store, "reset_mfa"):
            raise HTTPException(status_code=503, detail="User administration unavailable.")

        user = existing_user(store, user_id)
        uri = user_write(lambda: store.reset_mfa(user_id))
        record_user_event(principal, action="reset_mfa", target=user_id,
                          event_type="user_mfa_reset", detail={"sessions_revoked": True})

        return MfaResetResponse(user=user, totp_uri=uri)

    @app.post("/api/v1/users/{user_id}/reset-password", response_model=UserCredentialsResponse)
    def reset_user_password(
        user_id: str,
        request: Request,
        response: Response,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> UserCredentialsResponse:
        principal, store = user_admin(request, response, x_athenasec_csrf)
        user = existing_user(store, user_id)
        password = user_write(lambda: store.reset_password(user_id))
        record_user_event(principal, action="reset_password", target=user_id,
                          event_type="user_password_reset", detail={"sessions_revoked": True})

        return UserCredentialsResponse(user=user, temporary_password=password)

    def audit_view(request: Request, response: Response, operation):
        require_admin(request)
        response.headers["Cache-Control"] = "no-store"
        try:
            return operation()
        except OperatorAuditSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="Operator audit schema is not migrated. Run alembic upgrade head.",
            ) from exc

    @app.get("/api/v1/audit/verify", response_model=ChainVerification)
    def verify_audit_chain(request: Request, response: Response) -> ChainVerification:
        return audit_view(request, response, configured_operator_audit_store.verify_chain)

    @app.get("/api/v1/audit", response_model=AuditListResponse)
    def list_audit(
        request: Request,
        response: Response,
        actor: str | None = None,
        category: str | None = None,
        result: AuditResult | None = None,
        event_type: str | None = None,
        incident_id: str | None = None,
        alert_id: str | None = None,
        q: str | None = Query(default=None, max_length=200),
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = Query(default=DEFAULT_LIST_LIMIT, ge=1, le=MAX_LIST_LIMIT),
        cursor: str | None = None,
    ) -> AuditListResponse:
        require_admin(request)

        if since is not None:
            since = as_utc(since)
        if until is not None:
            until = as_utc(until)
        if since is not None and until is not None and since > until:
            raise HTTPException(status_code=400, detail="since must not be after until.")

        def collect():
            # Operator events carry no incident, so an incident filter excludes them.
            operator_events = (
                []
                if incident_id is not None
                else configured_operator_audit_store.list_events(
                    actor=actor, category=category, result=result,
                    event_type=event_type, since=since, until=until,
                )
            )
            incident_events = [
                incident_event_view(record)
                for record in configured_audit_store.list_incident_events(
                    incident_id=incident_id, event_type=event_type,
                    since=since, until=until,
                )
            ]
            return operator_events, incident_events

        operator_events, incident_events = audit_view(request, response, collect)

        entries = [
            event
            for event in [*operator_events, *incident_events]
            if view_matches(event, actor=actor, category=category, result=result,
                            alert_id=alert_id, q=q)
        ]
        entries.sort(key=lambda event: (as_utc(event.occurred_at), event.event_id), reverse=True)

        try:
            page, next_cursor = paginate(
                entries,
                sort_key=lambda event: event.occurred_at,
                id_key=lambda event: event.event_id,
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return AuditListResponse(
            total=len(entries),
            items=page,
            next_cursor=next_cursor,
            alert_events=(
                configured_audit_store.list_by_alert_id(alert_id)
                if alert_id is not None
                else []
            ),
        )

    @app.get("/api/v1/audit/{event_id}", response_model=AuditEvent)
    def get_audit_event(event_id: str, request: Request, response: Response) -> AuditEvent:
        def find():
            event = configured_operator_audit_store.get_event(event_id)
            if event is not None:
                return event
            record = configured_audit_store.get_incident_event(event_id)
            return incident_event_view(record) if record is not None else None

        event = audit_view(request, response, find)
        if event is None:
            raise HTTPException(status_code=404, detail=f"Audit event {event_id} was not found.")
        return event

    def case_view_for(operation):
        try:
            return operation()
        except CaseWorkflowSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="Case workflow schema is not migrated. Run alembic upgrade head.",
            ) from exc

    def render_case(record, *, include_details=True, include_history=True, connection=None):
        return build_case(
            record,
            investigation_store=store,
            workflow_store=configured_case_workflow_store,
            include_details=include_details,
            include_history=include_history,
            connection=connection,
        )

    def render_cases(records, *, include_details=True, include_history=True):
        shares_database = (
            isinstance(store, PostgresInvestigationStore)
            and isinstance(configured_case_workflow_store, PostgresCaseWorkflowStore)
            and store.database_url == configured_case_workflow_store.database_url
        )
        query = configured_case_workflow_store.read_connection() if shares_database and records else nullcontext()
        with query as connection:
            return [
                render_case(record, include_details=include_details, include_history=include_history,
                            connection=connection)
                for record in records
            ]

    @app.get("/api/v1/cases", response_model=CaseListResponse)
    def list_cases(
        request: Request,
        status: IncidentCaseStatus | None = None,
        incident_id: str | None = None,
        assigned_analyst: str | None = None,
        alert_id: str | None = None,
        q: str | None = Query(default=None, max_length=200),
        include_history: bool = True,
        limit: int = Query(default=DEFAULT_LIST_LIMIT, ge=1, le=MAX_LIST_LIMIT),
        cursor: str | None = None,
        authorization: str | None = Header(default=None),
    ) -> CaseListResponse:
        require_approval_identity(authorization, request=request)

        def collect():
            records = [
                record
                for record in configured_incident_response_store.list_all_incident_cases()
                if record.archived_at is None
                and (status is None or record.status == status)
                and (incident_id is None or record.incident_id == incident_id)
            ]
            # Filters based on the rendered view must be applied before pagination.
            needs_view_filter = any((assigned_analyst, alert_id, q))
            entries = (
                [
                    case for case in render_cases(records, include_details=False)
                    if case_matches(case, assigned_analyst=assigned_analyst, alert_id=alert_id, q=q)
                ]
                if needs_view_filter else records
            )
            page, next_cursor = paginate(
                entries,
                sort_key=lambda entry: entry.created_at,
                id_key=lambda entry: entry.case_id,
                limit=limit,
                cursor=cursor,
            )
            if needs_view_filter:
                by_id = {record.case_id: record for record in records}
                page = [by_id[case.case_id] for case in page]
            items = render_cases(page, include_history=include_history)
            return CaseListResponse(total=len(entries), items=items, next_cursor=next_cursor)

        try:
            return case_view_for(collect)
        except InvalidCursor as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/cases/{case_id}", response_model=Case)
    def get_case(
        case_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Case:
        require_approval_identity(authorization, request=request)
        record = configured_incident_response_store.get_incident_case(case_id)

        if record is None:
            raise HTTPException(status_code=404, detail=f"Case {case_id} was not found.")

        return case_view_for(lambda: render_case(record))

    def chat_get_case(case_id):
        record = configured_incident_response_store.get_incident_case(case_id)
        return None if record is None else case_view_for(lambda: render_case(record))

    def chat_list_cases():
        return case_view_for(lambda: [
            render_case(record)
            for record in configured_incident_response_store.list_all_incident_cases()
        ])

    def chat_recent_audit(limit):
        events = [
            *configured_operator_audit_store.list_events(),
            *[incident_event_view(record)
              for record in configured_audit_store.list_incident_events()],
        ]
        events.sort(key=lambda event: (as_utc(event.occurred_at), event.event_id), reverse=True)
        return events[:limit]

    def chat_audit(principal, action, target, detail):
        # Who did what to which record; never the question or the document text
        role = getattr(principal, "role", None)
        configured_operator_audit_store.append_event(
            actor_id=principal.operator_id,
            actor_role=role if role in ("Analyst", "Administrator") else "Analyst",
            category="Athena", action=action, target=target, result="Success",
            event_type=action.replace(".", "_"), detail=detail,
        )

    # Athena (the chat assistant): read-only; reuses this app's own sign-in and stores.
    register_chat_routes(
        app,
        require_identity=require_approval_identity,
        session_cookie_name=SESSION_COOKIE_NAME,
        store=configured_chat_store,
        sources=ChatSources(
            list_alerts=lambda since: store.list_alerts(since=since),
            get_alert=store.get,
            list_cases=chat_list_cases,
            get_case=chat_get_case,
            list_responses=lambda: build_response_runs(),
            runtime_status=build_runtime_status,
            list_approvals=lambda status: (
                configured_incident_response_store.list_approval_requests(status=status)),
            get_approval=configured_incident_response_store.get_approval_request,
            get_action=configured_incident_response_store.get_proposed_action,
            get_policy_decision=configured_incident_response_store.get_policy_decision,
            health=lambda: current_system_health(),
            recent_audit=chat_recent_audit,
            search_knowledge=lambda query, role, limit: configured_knowledge_base.search(
                query, role, limit),
        ),
        phraser=chat_phraser if chat_phraser is not None else build_phraser_from_env(),
        audit=chat_audit,
        knowledge=configured_knowledge_base,
    )

    # ----- Analyst actions from the website: close, reopen, assign, tick -----

    def require_browser_change(request: Request, csrf: str | None):
        # A signed-in person on the website, with the CSRF token every change carries
        principal = require_web_session(request)

        if not csrf or not secrets.compare_digest(csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")

        if not principal.can_read_approvals:
            raise HTTPException(status_code=403, detail="Read permission required.")

        return principal

    def record_operator_event(principal, *, category, action, target, event_type, detail, result="Success"):
        try:
            configured_operator_audit_store.append_event(
                actor_id=principal.operator_id,
                actor_role=principal.role,
                category=category,
                action=action,
                target=target,
                result=result,
                event_type=event_type,
                detail=detail,
            )
        except OperatorAuditSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="The change was saved but its audit event could not be recorded. Run alembic upgrade head.",
            ) from exc

    def alert_workflow_view(operation):
        try:
            return operation()
        except AlertWorkflowSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="Alert workflow schema is not migrated. Run alembic upgrade head.",
            ) from exc

    def with_alert_workflow(entries):
        workflows = alert_workflow_view(configured_alert_workflow_store.list_all)

        return [
            entry.model_copy(update={
                "analyst_status": workflows[entry.alert_id].status,
                "assigned_analyst": workflows[entry.alert_id].assigned_analyst,
            }) if entry.alert_id in workflows else entry
            for entry in entries
        ]

    def change_alert(alert_id, principal, *, status=None, assign=False):
        if store.get(alert_id) is None:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} was not found.")

        current = alert_workflow_view(lambda: configured_alert_workflow_store.get(alert_id))
        before_status = current.status if current is not None else "open"
        before_analyst = current.assigned_analyst if current is not None else None
        record = AlertWorkflowRecord(
            alert_id=alert_id,
            status=status or before_status,
            assigned_analyst=principal.name if assign else before_analyst,
            updated_at=datetime.now(timezone.utc),
            updated_by=principal.operator_id,
        )
        alert_workflow_view(lambda: configured_alert_workflow_store.save(record))

        if status is not None and status != before_status:
            record_operator_event(
                principal, category="alert", action="close" if status == "closed" else "reopen",
                target=alert_id, event_type="alert_status_changed",
                detail={"from": before_status, "to": status},
            )

        if assign and before_analyst != principal.name:
            record_operator_event(
                principal, category="alert", action="assign", target=alert_id,
                event_type="alert_assigned",
                detail={"from": before_analyst, "to": principal.name},
            )

        return alert_detail(alert_id)

    @app.post("/api/v1/alerts/{alert_id}/status", response_model=AlertDetail)
    def change_alert_status(
        alert_id: str,
        payload: StatusChangeRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> AlertDetail:
        principal = require_browser_change(request, x_athenasec_csrf)

        return change_alert(alert_id, principal, status=payload.status)

    @app.post("/api/v1/alerts/{alert_id}/assign", response_model=AlertDetail)
    def assign_alert(
        alert_id: str,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> AlertDetail:
        # Assigns the alert to the person signed in ("Assign to me")
        principal = require_browser_change(request, x_athenasec_csrf)

        return change_alert(alert_id, principal, assign=True)

    def case_or_404(case_id):
        record = configured_incident_response_store.get_incident_case(case_id)

        if record is None:
            raise HTTPException(status_code=404, detail=f"Case {case_id} was not found.")

        return record

    def save_case_workflow(case_id, *, now, connection=None, **changes):
        db = {} if connection is None else {"connection": connection}
        current = configured_case_workflow_store.get_workflow(case_id, **db)
        base = current.model_dump() if current is not None else {
            "case_id": case_id, "assigned_analyst": None, "summary": None,
            "closed_at": None, "version": 0,
        }
        base.update(changes, updated_at=now, version=base["version"] + 1)
        configured_case_workflow_store.save_workflow(CaseWorkflowRecord(**base), **db)

    def add_case_note(case_id, *, now, title, description, author, connection=None):
        db = {} if connection is None else {"connection": connection}
        if connection is not None:
            seq = configured_case_workflow_store.next_note_sequence(case_id, connection=connection)
        else:
            notes = configured_case_workflow_store.list_notes(case_id)
            seq = max((note.seq for note in notes), default=0) + 1
        configured_case_workflow_store.append_note(CaseNoteRecord(
            case_id=case_id, seq=seq,
            occurred_at=now, title=title, description=description, author=author,
        ), **db)

    case_status_slots = BoundedSemaphore(2)
    local_case_status_lock = Lock()
    postgres_case_status = (
        isinstance(configured_incident_response_store, PostgresIncidentResponseStore)
        and isinstance(configured_case_workflow_store, PostgresCaseWorkflowStore)
        and isinstance(configured_operator_audit_store, PostgresOperatorAuditStore)
        and configured_incident_response_store.database_url
        == configured_case_workflow_store.database_url
        == configured_operator_audit_store.database_url
    )

    def case_record_for_change(case_id, connection=None):
        record = (
            case_or_404(case_id) if connection is None
            else configured_incident_response_store.lock_incident_case(case_id, connection=connection)
        )
        if record is None or record.archived_at is not None:
            raise HTTPException(status_code=404, detail="Case was not found in the active queue.")
        return record

    def case_has_response_obligation(incident_id, connection):
        if connection is not None:
            unresolved, = connection.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM containment_expiries
                    WHERE incident_id=%s AND status<>'COMPLETED'
                    UNION ALL
                    SELECT 1 FROM response_actions r
                    LEFT JOIN cortex_reconciliations c USING (response_action_id)
                    WHERE r.incident_id=%s AND (
                        r.status='started' OR c.outcome IN ('unknown', 'dispatch_pending', 'rollback_pending')
                    )
                )
            """, (incident_id, incident_id)).fetchone()
            return unresolved
        for response in configured_incident_response_store.list_response_actions(incident_id=incident_id):
            if response.status == "started":
                return True
            if configured_containment_expiry_store is not None:
                expiry = configured_containment_expiry_store.get_expiry(
                    containment_expiry_id(response_action_id=response.response_action_id)
                )
                if expiry is not None and expiry.status != "COMPLETED":
                    return True
        return False

    def apply_case_status(case_id, status, principal, *, connection=None):
        db = {} if connection is None else {"connection": connection}
        record = case_record_for_change(case_id, connection)
        before = "closed" if record.status in ("closed", "resolved") else "open"
        if status == before:
            return record, False

        if status == "closed" and case_has_response_obligation(record.incident_id, connection):
            raise HTTPException(status_code=409, detail="The case has an active or unresolved response.")

        now = datetime.now(timezone.utc)
        updated = record.model_copy(update={"status": status, "updated_at": now})
        closed = status == "closed"
        configured_incident_response_store.save_incident_case(updated, **db)
        save_case_workflow(case_id, now=now, closed_at=now if closed else None, **db)
        add_case_note(
            case_id, now=now, title="Case closed" if closed else "Case reopened",
            description=f"{'Closed' if closed else 'Reopened'} by {principal.name}.",
            author=principal.name, **db,
        )
        configured_operator_audit_store.append_event(
            actor_id=principal.operator_id, actor_role=principal.role,
            category="case", action="close" if closed else "reopen",
            target=case_id, result="Success", event_type="case_status_changed",
            detail={"from": record.status, "to": status}, **db,
        )
        return updated, True

    def case_write_connection():
        if postgres_case_status:
            return configured_incident_response_store.case_status_connection()
        return nullcontext()

    def update_case_record(operation, connection):
        try:
            if connection is not None:
                with connection.transaction():
                    connection.execute("SET LOCAL lock_timeout = '2s'")
                    return operation(connection)
            with local_case_status_lock:
                return operation(None)
        except (CaseWorkflowSchemaNotReady, OperatorAuditSchemaNotReady) as exc:
            raise HTTPException(status_code=503, detail="Case workflow or audit schema is unavailable.") from exc
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="Case status storage is unavailable.") from exc

    def admit_case_status_operation():
        if not case_status_slots.acquire(blocking=False):
            raise HTTPException(
                status_code=503, detail="Case status updates are busy. Retry shortly.",
                headers={"Retry-After": "1"},
            )

    class BulkCaseStatusRequest(StatusChangeRequest):
        case_ids: list[str] = Field(min_length=1, max_length=500)

    class BulkCaseStatusItem(BaseModel):
        case_id: str
        outcome: Literal["updated", "unchanged", "not_found", "unavailable", "protected"]

    @app.post("/api/v1/cases/status/bulk", response_model=list[BulkCaseStatusItem])
    def change_case_status_bulk(
        payload: BulkCaseStatusRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ):
        principal = require_browser_change(request, x_athenasec_csrf)
        admit_case_status_operation()
        try:
            with case_write_connection() as connection:
                results = []
                unavailable = False
                for case_id in dict.fromkeys(payload.case_ids):
                    if unavailable:
                        results.append(BulkCaseStatusItem(case_id=case_id, outcome="unavailable"))
                        continue
                    try:
                        _, changed = update_case_record(
                            lambda db: apply_case_status(case_id, payload.status, principal, connection=db),
                            connection,
                        )
                        outcome = "updated" if changed else "unchanged"
                    except HTTPException as exc:
                        if exc.status_code not in (404, 409, 503):
                            raise
                        unavailable = exc.status_code == 503
                        outcome = {404: "not_found", 409: "protected", 503: "unavailable"}[exc.status_code]
                    results.append(BulkCaseStatusItem(case_id=case_id, outcome=outcome))
                return results
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="Case status storage is unavailable.") from exc
        finally:
            case_status_slots.release()

    @app.post("/api/v1/cases/{case_id}/status", response_model=Case)
    def change_case_status(
        case_id: str,
        payload: StatusChangeRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> Case:
        principal = require_browser_change(request, x_athenasec_csrf)
        admit_case_status_operation()
        try:
            with case_write_connection() as connection:
                updated, _ = update_case_record(
                    lambda db: apply_case_status(case_id, payload.status, principal, connection=db),
                    connection,
                )
            return case_view_for(lambda: render_case(updated))
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="Case status storage is unavailable.") from exc
        finally:
            case_status_slots.release()

    @app.post("/api/v1/cases/{case_id}/assign", response_model=Case)
    def assign_case(
        case_id: str,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> Case:
        principal = require_browser_change(request, x_athenasec_csrf)
        def apply(connection):
            db = {} if connection is None else {"connection": connection}
            record = case_record_for_change(case_id, connection)
            current = configured_case_workflow_store.get_workflow(case_id, **db)
            before = current.assigned_analyst if current is not None else None
            if before == principal.name:
                return record

            now = datetime.now(timezone.utc)
            save_case_workflow(case_id, now=now, assigned_analyst=principal.name, **db)
            add_case_note(
                case_id, now=now, title="Case assigned",
                description=f"Assigned to {principal.name}.", author=principal.name, **db,
            )
            configured_operator_audit_store.append_event(
                actor_id=principal.operator_id, actor_role=principal.role,
                category="case", action="assign", target=case_id, result="Success",
                event_type="case_assigned", detail={"from": before, "to": principal.name}, **db,
            )
            return record

        admit_case_status_operation()
        try:
            with case_write_connection() as connection:
                record = update_case_record(apply, connection)
            return case_view_for(lambda: render_case(record))
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="Case workflow storage is unavailable.") from exc
        finally:
            case_status_slots.release()

    @app.put("/api/v1/cases/{case_id}/actions/{position}", response_model=Case)
    def update_case_action(
        case_id: str,
        payload: CaseActionUpdateRequest,
        request: Request,
        position: int = Path(ge=0),
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> Case:
        # Ticks or unticks one recommended action. Actions waiting on an approval
        # follow that approval and cannot be ticked by hand.
        principal = require_browser_change(request, x_athenasec_csrf)
        record = case_record_for_change(case_id)
        actions = case_view_for(lambda: render_case(record)).recommended_actions
        action = next((item for item in actions if item.position == position), None)

        if action is None:
            raise HTTPException(status_code=404, detail=f"Case {case_id} has no action {position}.")

        if action.approval_id:
            raise HTTPException(
                status_code=409,
                detail="This action follows its approval and cannot be ticked by hand.",
            )

        if action.done != payload.done:
            stored = [
                CaseActionRecord(
                    case_id=case_id, position=item.position, label=item.label,
                    proposed_action_id=item.proposed_action_id, approval_id=item.approval_id,
                    done=payload.done if item.position == position else item.done,
                )
                for item in actions
            ]
            case_view_for(lambda: configured_case_workflow_store.replace_actions(case_id, stored))
            record_operator_event(
                principal, category="case", action="update", target=case_id,
                event_type="case_action_updated",
                detail={"position": position, "label": action.label, "done": payload.done},
            )

        return case_view_for(lambda: render_case(record))

    # ----- Configuration (admin) and the signed-in person's settings and profile -----

    def settings_view(operation):
        try:
            return operation()
        except SettingsSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="Settings schema is not migrated. Run alembic upgrade head.",
            ) from exc

    def require_self(request: Request, csrf: str | None):
        principal = require_web_session(request)

        if not csrf or not secrets.compare_digest(csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")

        return principal

    @app.get("/api/v1/configuration", response_model=ConfigurationDocument)
    def get_configuration(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> ConfigurationDocument:
        require_approval_identity(authorization, request=request)

        return configuration_in_force()

    @app.put("/api/v1/configuration", response_model=ConfigurationDocument)
    def update_configuration(
        payload: ConfigurationUpdateRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> ConfigurationDocument:
        principal = require_admin(request)

        if not x_athenasec_csrf or not secrets.compare_digest(x_athenasec_csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")

        before = configuration_in_force()
        values = ConfigurationValues(**payload.model_dump(exclude={"base_version"}))
        if "minimum_alert_display_risk" not in payload.model_fields_set:
            values.minimum_alert_display_risk = before.minimum_alert_display_risk

        try:
            settings_view(lambda: configured_settings_store.put(
                "configuration", values.model_dump(), base_version=payload.base_version,
                updated_by=principal.operator_id,
            ))
        except SettingsVersionConflict as exc:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Someone else saved the configuration first (version {exc.current_version}). "
                    "Reload to see it, then make your change again."
                ),
            ) from exc

        changed = {
            field: {"from": getattr(before, field), "to": getattr(values, field)}
            for field in ConfigurationValues.model_fields
            if getattr(before, field) != getattr(values, field)
        }
        if changed:
            record_operator_event(principal, category="configuration", action="update",
                                  target="configuration", event_type="configuration_updated",
                                  detail=changed)

        return configuration_in_force()

    @app.get("/api/v1/me/settings", response_model=UserSettings)
    def get_my_settings(request: Request) -> UserSettings:
        principal = require_web_session(request)
        saved = settings_view(lambda: configured_settings_store.get(f"user-settings:{principal.operator_id}"))

        return UserSettings(**saved.document) if saved is not None else UserSettings()

    @app.put("/api/v1/me/settings", response_model=UserSettings)
    def update_my_settings(
        payload: UserSettings,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> UserSettings:
        principal = require_self(request, x_athenasec_csrf)
        settings_view(lambda: configured_settings_store.put(
            f"user-settings:{principal.operator_id}", payload.model_dump(),
            base_version=None, updated_by=principal.operator_id,
        ))

        return payload

    def my_profile(principal) -> ProfileDocument:
        user = user_write(lambda: configured_browser_auth_store.get_user(principal.operator_id)) \
            if hasattr(configured_browser_auth_store, "get_user") else None
        extra = settings_view(lambda: configured_settings_store.get(f"user-profile:{principal.operator_id}"))
        timezone_name = (extra.document.get("timezone") if extra is not None else None) or "Asia/Dubai"

        if user is None:
            return ProfileDocument(user_id=principal.operator_id, role=principal.role,
                                   display_name=principal.name, email=principal.email,
                                   timezone=timezone_name)

        return ProfileDocument(user_id=user.user_id, role=user.role, display_name=user.name,
                               email=user.email, department=user.department, phone=user.phone,
                               timezone=timezone_name)

    @app.get("/api/v1/me/profile", response_model=ProfileDocument)
    def get_my_profile(request: Request) -> ProfileDocument:
        return my_profile(require_web_session(request))

    @app.put("/api/v1/me/profile", response_model=ProfileDocument)
    def update_my_profile(
        payload: ProfileUpdateRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> ProfileDocument:
        principal = require_self(request, x_athenasec_csrf)
        store = configured_browser_auth_store

        if not hasattr(store, "update_user"):
            raise HTTPException(status_code=503, detail="User administration unavailable.")

        before = my_profile(principal)
        user_write(lambda: store.update_user(
            principal.operator_id, name=payload.display_name, email=payload.email,
            role=principal.role, department=payload.department, phone=payload.phone,
        ))
        settings_view(lambda: configured_settings_store.put(
            f"user-profile:{principal.operator_id}", {"timezone": payload.timezone},
            base_version=None, updated_by=principal.operator_id,
        ))
        after = my_profile(principal)
        changed = {
            field: {"from": getattr(before, field), "to": getattr(after, field)}
            for field in ("display_name", "email", "department", "phone", "timezone")
            if getattr(before, field) != getattr(after, field)
        }
        if changed:
            record_operator_event(principal, category="user", action="update",
                                  target=principal.operator_id, event_type="profile_updated",
                                  detail=changed)

        return after

    @app.get("/api/v1/me/activity", response_model=AccountActivityResponse)
    def my_activity(request: Request, response: Response) -> AccountActivityResponse:
        # The signed-in person's own sign-in history (Profile page)
        principal = require_web_session(request)
        response.headers["Cache-Control"] = "no-store"
        store = configured_browser_auth_store

        if not hasattr(store, "list_auth_events"):
            return AccountActivityResponse(items=[])

        return AccountActivityResponse(items=[
            AccountActivityEntry(event_type=event_type, recorded_at=recorded_at)
            for event_type, recorded_at in store.list_auth_events(principal.operator_id, limit=10)
        ])

    @app.post("/api/v1/me/password", status_code=204)
    def change_my_password(
        payload: PasswordChangeRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> Response:
        principal = require_self(request, x_athenasec_csrf)
        store = configured_browser_auth_store

        if not hasattr(store, "change_password"):
            raise HTTPException(status_code=503, detail="User administration unavailable.")

        def change():
            try:
                store.change_password(principal.operator_id, payload.current_password, payload.new_password)
            except InvalidCredentials as exc:
                # A wrong current password, not a malformed request
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        user_write(change)

        record_operator_event(principal, category="user", action="change_password",
                              target=principal.operator_id, event_type="password_changed",
                              detail={})

        return Response(status_code=204)

    # ----- Executed responses (Incident Response page) -----

    def build_response_runs(
        incident_id: str | None = None, investigation_id: str | None = None,
    ) -> list[ResponseRun]:
        responses = configured_incident_response_store
        latest = {}

        for kind, records, when, identity in (
            ("result", responses.list_action_results(incident_id=incident_id), "recorded_at", "action_result_id"),
            ("verification", responses.list_action_verifications(incident_id=incident_id), "verified_at", "verification_id"),
            ("rollback", responses.list_action_rollbacks(incident_id=incident_id), "recorded_at", "rollback_id"),
        ):
            for record in records:  # newest first, so the first one seen wins
                latest.setdefault((kind, record.response_action_id), (record, when, identity))

        def step(entry):
            if entry is None:
                return None
            record, when, identity = entry
            details = record.details
            report = details.get("cortex_result")
            if not isinstance(report, dict):
                report = details

            def recorded_text(fields, key):
                value = fields.get(key)
                return value if isinstance(value, str) else None

            restoration = details.get("restoration_verification")
            restoration = restoration if isinstance(restoration, dict) else {}
            return ResponseStep(
                status=record.status, message=record.message, at=getattr(record, when),
                record_id=getattr(record, identity),
                cortex_job_id=recorded_text(report, "cortex_job_id"),
                cortex_responder_id=recorded_text(details, "responder_id"),
                cortex_job_status=recorded_text(report, "cortex_job_status"),
                verification_source=recorded_text(details, "verification_source"),
                enforcement_id=recorded_text(details, "enforcement_id"),
                enforcement_kind=recorded_text(details, "enforcement_kind"),
                monitored_asset=recorded_text(details, "monitored_asset"),
                restoration_verification_job_id=recorded_text(restoration, "cortex_job_id"),
                restoration_verifier_id=recorded_text(restoration, "responder_id"),
                blocked=details.get("blocked") if isinstance(details.get("blocked"), bool) else None,
                action_type=getattr(record, "rollback_action_type", None),
            )

        runs = []
        recovery_outcomes = (
            responses.list_cortex_recovery_outcomes(incident_id=incident_id)
            if isinstance(responses, PostgresIncidentResponseStore) else {}
        )
        endpoint_records = (
            responses.list_recorded_endpoint_evidence(incident_id=incident_id)
            if isinstance(responses, PostgresIncidentResponseStore) else {}
        )
        roles = {}

        def approver(user_id):
            # (role, name): Administrators approve as SOC lead, Analysts as SOC analyst
            if user_id not in roles:
                user = None
                if hasattr(configured_browser_auth_store, "get_user"):
                    try:
                        user = configured_browser_auth_store.get_user(user_id)
                    except UsersSchemaNotReady:
                        user = None
                roles[user_id] = (None, None) if user is None else (
                    "soc_lead" if user.role == "Administrator" else "soc_analyst", user.name
                )
            return roles[user_id]

        for action in responses.list_response_actions(incident_id=incident_id):
            proposed = responses.get_proposed_action(action.proposed_action_id)
            if proposed is not None and proposed.incident_id != action.incident_id:
                proposed = None
            if investigation_id is not None and (
                proposed is None or proposed.investigation_id != investigation_id
            ):
                continue
            approval = responses.get_approval_request(action.approval_id) if action.approval_id else None
            if approval is not None and (
                approval.incident_id != action.incident_id
                or approval.proposed_action_id != action.proposed_action_id
            ):
                approval = None
            investigation = (
                store.get_incident_investigation(proposed.investigation_id) if proposed is not None else None
            )
            decision_id = approval.policy_decision_id if approval is not None else action.scheduling_decision_id
            if decision_id is None and investigation is not None:
                snapshot = store.get(investigation.primary_alert_id)
                candidates = (
                    [decision for decision in snapshot.action_policy_decisions
                     if decision.proposed_action_id == action.proposed_action_id
                     and decision.incident_id == action.incident_id]
                    if snapshot is not None and snapshot.investigation_id == proposed.investigation_id
                    else []
                )
                if len(candidates) == 1:
                    decision_id = candidates[0].decision_id
            decision = responses.get_policy_decision(decision_id) if decision_id else None
            if decision is not None and (
                decision.incident_id != action.incident_id
                or decision.proposed_action_id != action.proposed_action_id
            ):
                decision = None
            minutes = proposed.parameters.get("duration_minutes") if proposed is not None else None
            minutes = minutes if isinstance(minutes, int) else None
            started = approval.decided_at if approval is not None and approval.decided_at else action.created_at

            expiry = configured_containment_expiry_store.get_expiry(
                containment_expiry_id(response_action_id=action.response_action_id)
            ) if proposed is not None and proposed.reversible else None
            if expiry is not None and (
                expiry.incident_id != action.incident_id
                or expiry.proposed_action_id != action.proposed_action_id
                or expiry.response_action_id != action.response_action_id
                or expiry.target != proposed.target
                or expiry.rollback_action_type != proposed.rollback_action_type
            ):
                expiry = None
            result = latest.get(("result", action.response_action_id))
            verification = latest.get(("verification", action.response_action_id))
            if verification is not None and verification[0].proposed_action_id != action.proposed_action_id:
                verification = None
            rollback = latest.get(("rollback", action.response_action_id))
            if rollback is not None and (
                proposed is None or rollback[0].proposed_action_id != proposed.proposed_action_id
                or rollback[0].target != proposed.target
                or rollback[0].rollback_action_type != proposed.rollback_action_type
                or verification is None or rollback[0].verification_id != verification[0].verification_id
            ):
                rollback = None
            recovery_outcome = recovery_outcomes.get(action.response_action_id)
            restoration = None
            if expiry is not None:
                if expiry.status == "COMPLETED":
                    # The worker records COMPLETED only after independent restoration verification.
                    restoration = "restored" if rollback and rollback[0].status == "completed" else "unverified"
                elif expiry.status == "FAILED":
                    restoration = "failed"
                elif expiry.status == "CLAIMED":
                    restoration = "in_progress"
                elif expiry.status == "PENDING":
                    if expiry.due_at <= datetime.now(timezone.utc):
                        restoration = "pending"
                    elif verification and verification[0].status == "SUCCESS" and not rollback:
                        restoration = "active"
            elif rollback is not None:
                restoration = "failed" if rollback[0].status == "failed" else "unverified"
            if expiry is not None and expiry.external_verification_job_id:
                restoration = "restored"
            restoration_details = rollback[0].details.get("restoration_verification", {}) if rollback else {}
            initiation = restoration_details.get("initiation") if isinstance(restoration_details, dict) else None
            restoration_method = (
                "external" if expiry is not None and expiry.external_verification_job_id
                else initiation if restoration == "restored" and initiation in {"manual", "scheduled"}
                else None
            )
            if recovery_outcome == "rollback_verified":
                restoration = "restored"
            elif recovery_outcome in {"unknown", "rollback_absence_observed"} and restoration != "restored":
                restoration = "unverified"
            result_step = step(result)
            if result_step is not None and proposed is not None and (
                proposed.action_type == "block_ip" and proposed.target_type == "ip"
                and not action_binding_pin(proposed)
            ):
                binding, _ = manager_input_binding(block_origin(proposed), proposed.target, firewall_hostname)
                if binding is not None:
                    result_step = result_step.model_copy(update={
                        "enforcement_kind": binding["enforcement_location"],
                        "monitored_asset": binding["observed_host"],
                    })
            endpoint_record = endpoint_records.get(action.response_action_id)
            endpoint_evidence = (
                endpoint_record[1]
                if proposed is not None and endpoint_record is not None and endpoint_record[0] == decision_id
                else None
            )
            runs.append(ResponseRun(
                response_action_id=action.response_action_id,
                incident_id=action.incident_id,
                dispatch_note=action.dispatch_note,
                alert_id=investigation.primary_alert_id if investigation is not None else None,
                investigation_id=proposed.investigation_id if proposed is not None else None,
                external_verification_job_id=expiry.external_verification_job_id if expiry else None,
                endpoint_observed_at=expiry.endpoint_observed_at if expiry else None,
                endpoint_observed_state=expiry.endpoint_observed_state if expiry else None,
                restoration_method=restoration_method,
                proposed_action_id=action.proposed_action_id,
                approval_id=action.approval_id,
                policy_decision_id=decision_id,
                policy_id=decision.policy_id if decision is not None else None,
                action_policy_version=decision.action_policy_version if decision is not None else None,
                policy_outcome=decision.outcome if decision is not None else None,
                approval_status=approval.status if approval is not None else None,
                action_type=proposed.action_type if proposed is not None else None,
                target_type=proposed.target_type if proposed is not None else None,
                target=proposed.target if proposed is not None else None,
                duration_minutes=minutes,
                reason=proposed.reason if proposed is not None else None,
                status=action.status,
                executor=action.executor,
                created_at=action.created_at,
                approved_by=approval.decided_by if approval is not None and approval.status == "APPROVED" else None,
                approver_role=approver(approval.decided_by)[0] if approval is not None and approval.status == "APPROVED" and approval.decided_by else None,
                approver_name=approver(approval.decided_by)[1] if approval is not None and approval.status == "APPROVED" and approval.decided_by else None,
                approved_at=approval.decided_at if approval is not None and approval.status == "APPROVED" else None,
                endpoint_evidence=endpoint_evidence,
                result=result_step,
                verification=step(verification),
                rollback=step(rollback),
                expires_at=expiry.due_at if expiry else started + timedelta(minutes=minutes) if minutes else None,
                expiry_status=expiry.status if expiry else None,
                expiry_error=expiry.last_error if expiry else None,
                expiry_id=expiry.expiry_id if expiry else None,
                expiry_completed_at=expiry.completed_at if expiry else None,
                recovery_outcome=recovery_outcome,
                restoration_status=restoration,
            ))

        return runs

    @app.get("/api/v1/responses/enrolled")
    def list_enrolled_responses(
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        include_native: bool = False,
    ):
        if include_native:
            return managed_response_inventory(request, response)
        principal = require_approval_identity(authorization, request=request)
        can_restore = getattr(principal, "role", None) == "Administrator"

        if enrolled_runtime is None:
            return {"available": False, "items": []}

        items = []

        for action_id, incident_id, phase, payload, updated_at in enrolled_runtime.state.list_runs():
            action = configured_incident_response_store.get_proposed_action(action_id)

            if action is None or action.incident_id != incident_id:
                continue

            status = enrolled_runtime.status_from_row(action, (phase, payload))

            if status is None:
                continue

            items.append({
                "action_id": action_id,
                "incident_id": incident_id,
                "investigation_id": action.investigation_id,
                "action_type": action.action_type,
                "target": action.target,
                "duration_minutes": action.parameters.get("duration_minutes"),
                "status": status["status"],
                "note": status["note"],
                "deadline": payload.get("deadline"),
                "updated_at": updated_at.isoformat(),
                "can_restore": bool(can_restore and status["can_restore"]),
            })

        return {"available": True, "items": items}

    @app.get("/api/v1/responses", response_model=ResponseRunListResponse)
    def list_responses(
        request: Request,
        incident_id: str | None = None,
        limit: int = Query(default=DEFAULT_LIST_LIMIT, ge=1, le=MAX_LIST_LIMIT),
        cursor: str | None = None,
        authorization: str | None = Header(default=None),
    ) -> ResponseRunListResponse:
        require_approval_identity(authorization, request=request)
        runs = build_response_runs(incident_id=incident_id)

        try:
            page, next_cursor = paginate(
                runs,
                sort_key=lambda run: run.created_at,
                id_key=lambda run: run.response_action_id,
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return ResponseRunListResponse(total=len(runs), items=page, next_cursor=next_cursor)

    @app.get("/api/v1/investigations/{alert_id}/responses", response_model=InvestigationResponses)
    def list_investigation_responses(
        alert_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> InvestigationResponses:
        principal = require_approval_identity(authorization, request=request)
        investigation = get_investigation(alert_id)
        runs = (
            build_response_runs(
                incident_id=investigation.incident_id,
                investigation_id=investigation.investigation_id,
            )
            if investigation.incident_id is not None and investigation.investigation_id is not None
            else []
        )
        return InvestigationResponses(
            total=len(runs), items=runs, proposals=read_investigation_proposals(
                investigation, can_restore=getattr(principal, "role", None) == "Administrator",
            ),
        )

    def read_investigation_proposals(investigation, *, can_restore=False):
        if investigation.incident_id is None or not investigation.proposed_actions:
            return []
        responses = configured_incident_response_store
        events = configured_audit_store.list_incident_events(incident_id=investigation.incident_id)
        notes = {}
        for event in sorted(events, key=lambda item: (item.timestamp, item.audit_id)):
            if event.entity_type == "proposed_action" and event.event_type in {
                "structured_response_blocked", "structured_response_shadowed",
                "structured_cortex_execution_blocked", "endpoint_dispatched_unverified",
            }:
                notes[event.entity_id] = event
        cases = sorted(
            responses.list_incident_cases(investigation.incident_id),
            key=lambda case: (case.updated_at, case.case_id),
        )
        case_by_decision = {
            case.policy_decision_id: case
            for case in cases
            if case.investigation_id == investigation.investigation_id
        }
        views = []
        endpoint_rows = enrolled_runtime.state.batch(item.proposed_action_id for item in investigation.proposed_actions) \
            if enrolled_runtime is not None else {}
        for snapshot in investigation.proposed_actions:
            action = responses.get_proposed_action(snapshot.proposed_action_id)
            if action is None or action.incident_id != investigation.incident_id or action.investigation_id != investigation.investigation_id:
                continue
            decision = next((
                record for ref in reversed(investigation.action_policy_decisions)
                if ref.proposed_action_id == action.proposed_action_id
                and (record := responses.get_policy_decision(ref.decision_id)) is not None
                and record.proposed_action_id == action.proposed_action_id
                and record.incident_id == action.incident_id
            ), None)
            approval = next((
                record for ref in reversed(investigation.approval_requests)
                if ref.proposed_action_id == action.proposed_action_id
                and (record := responses.get_approval_request(ref.approval_id)) is not None
                and record.proposed_action_id == action.proposed_action_id
                and record.incident_id == action.incident_id
                and decision is not None and record.policy_decision_id == decision.decision_id
            ), None)
            case = case_by_decision.get(decision.decision_id) if decision else None
            endpoint_status = enrolled_runtime.status_from_row(action, endpoint_rows.get(action.proposed_action_id)) \
                if enrolled_runtime is not None else None
            if endpoint_status and not can_restore:
                endpoint_status["can_restore"] = False
            dispatch_event = notes.get(action.proposed_action_id)
            dispatch_status = None
            dispatch_note = endpoint_status["note"] if endpoint_status else (case.reason if case else None)
            if not endpoint_status and dispatch_event is not None:
                dispatch_note = dispatch_event.message
                if dispatch_event.event_type in {"structured_response_blocked", "structured_cortex_execution_blocked"}:
                    dispatch_status = "Withheld before dispatch"
                if (dispatch_event.event_type == "structured_cortex_execution_blocked"
                        and dispatch_event.details.get("attribution") != "action" and decision is not None
                        and any(item.policy_decision_id != decision.decision_id
                                and item.created_at < decision.decided_at and item.reason == dispatch_note
                                for item in cases)):
                    dispatch_note = ("Dispatch was withheld. The legacy note repeated an earlier "
                                     "case reason and could not be attributed to this action.")
            views.append(ProposedResponseView(
                proposed_action_id=action.proposed_action_id,
                action_type=action.action_type,
                target=action.target,
                proposed_at=action.proposed_at,
                policy_id=decision.policy_id if decision else None,
                policy_version=decision.action_policy_version if decision else None,
                policy_outcome=decision.outcome if decision else None,
                policy_reason=decision.reason if decision else None,
                approval_status=approval.status if approval else None,
                dispatch_status=dispatch_status,
                dispatch_note=dispatch_note,
                endpoint_status=endpoint_status,
            ))
        return views

    @app.get("/api/v1/dashboard/summary", response_model=DashboardSummary)
    def dashboard_summary(
        request: Request,
        window: DashboardWindow = "24h",
        group_by_incident: bool = False,
        role: UserRole | None = None,
        authorization: str | None = Header(default=None),
    ) -> DashboardSummary:
        principal = require_approval_identity(authorization, request=request)
        caller_role = getattr(principal, "role", None)
        view = role or caller_role or "Analyst"

        # The role picks a view; it must not widen what the caller may see.
        if view == "Administrator" and caller_role != "Administrator":
            raise HTTPException(
                status_code=403,
                detail="Administrator permission required for the administrator summary.",
            )

        try:
            return build_dashboard_summary(
                window=window,
                role=view,
                caller_id=principal.operator_id,
                now=dashboard_module.utc_now(),
                investigation_store=store,
                response_store=configured_incident_response_store,
                workflow_store=configured_case_workflow_store,
                runtime_status=build_runtime_status,
                group_by_incident=group_by_incident,
            )
        except CaseWorkflowSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="Case workflow schema is not migrated. Run alembic upgrade head.",
            ) from exc

    def policy_view(operation):
        try:
            return operation()
        except PolicySchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="Response policy schema is not migrated. Run alembic upgrade head.",
            ) from exc

    def current_policy_document():
        return build_policy_document(
            policy_view(configured_response_policy_store.get_current),
            protected_targets=read_protected_targets(
                configured_target_protection_registry
            ),
        )

    @app.get("/api/v1/policies", response_model=PolicyDocument)
    def get_policies(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> PolicyDocument:
        require_approval_identity(authorization, request=request)

        return current_policy_document()

    @app.get("/api/v1/policies/versions", response_model=PolicyVersionListResponse)
    def list_policy_versions(
        request: Request,
        limit: int = Query(default=DEFAULT_LIST_LIMIT, ge=1, le=MAX_LIST_LIMIT),
        cursor: str | None = None,
        authorization: str | None = Header(default=None),
    ) -> PolicyVersionListResponse:
        require_approval_identity(authorization, request=request)
        records = policy_view(configured_response_policy_store.list_versions)

        try:
            page, next_cursor = paginate(
                records,
                sort_key=lambda record: record.created_at,
                id_key=lambda record: f"{record.version:010d}",
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return PolicyVersionListResponse(
            total=len(records),
            items=[
                PolicyVersionSummary(
                    version=r.version,
                    created_at=r.created_at,
                    created_by=r.created_by,
                    reason=r.reason,
                    whitelist_count=len(r.whitelist),
                    blacklist_count=len(r.blacklist),
                )
                for r in page
            ],
            next_cursor=next_cursor,
        )

    @app.get("/api/v1/policies/versions/{version}", response_model=PolicyDocument)
    def get_policy_version(
        request: Request,
        version: int = Path(ge=1),
        authorization: str | None = Header(default=None),
    ) -> PolicyDocument:
        require_approval_identity(authorization, request=request)
        record = policy_view(lambda: configured_response_policy_store.get_version(version))

        if record is None:
            raise HTTPException(status_code=404, detail=f"Policy version {version} was not found.")

        return build_policy_document(
            record,
            protected_targets=read_protected_targets(configured_target_protection_registry),
        )

    @app.put("/api/v1/policies", response_model=PolicyDocument)
    def update_policies(
        payload: PolicyUpdateRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> PolicyDocument:
        principal = require_admin(request)

        if not x_athenasec_csrf or not secrets.compare_digest(
            x_athenasec_csrf, principal.csrf_token
        ):
            raise HTTPException(status_code=403, detail="CSRF token required.")

        try:
            record = policy_view(
                lambda: configured_response_policy_store.append_version(
                    base_version=payload.base_version,
                    whitelist=payload.whitelist,
                    blacklist=payload.blacklist,
                    reason=payload.reason,
                    created_by=principal.operator_id,
                )
            )
        except PolicyVersionConflict as exc:
            record_policy_audit(
                principal, result="Failed", target="policy",
                detail={
                    "base_version": payload.base_version,
                    "current_version": exc.current_version,
                    "error": "stale_version",
                },
            )
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Policy version is stale: the latest version is "
                    f"{exc.current_version}, base_version was {payload.base_version}."
                ),
            ) from exc

        record_policy_audit(
            principal, result="Success", target=f"policy-v{record.version}",
            detail={
                "base_version": payload.base_version,
                "version": record.version,
                "whitelist_count": len(record.whitelist),
                "blacklist_count": len(record.blacklist),
                "reason": record.reason,
                "enforced": False,
            },
        )

        return build_policy_document(
            record,
            protected_targets=read_protected_targets(configured_target_protection_registry),
        )

    def action_policy_view(read):
        try:
            return read()
        except ActionPolicySchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="Action policy schema is not migrated. Run alembic upgrade head.",
            ) from exc

    @app.get("/api/v1/policies/actions", response_model=ActionPolicyDocument)
    def get_action_policy(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> ActionPolicyDocument:
        # The whitelist and blacklist the agent enforces right now
        require_approval_identity(authorization, request=request)

        return action_policy_view(lambda: current_or_default(configured_action_policy_store))

    @app.get(
        "/api/v1/policies/actions/versions",
        response_model=ActionPolicyVersionListResponse,
    )
    def list_action_policy_versions(
        request: Request,
        limit: int = Query(default=DEFAULT_LIST_LIMIT, ge=1, le=MAX_LIST_LIMIT),
        cursor: str | None = None,
    ) -> ActionPolicyVersionListResponse:
        require_admin(request)
        records = action_policy_view(configured_action_policy_store.list_versions)

        try:
            page, next_cursor = paginate(
                records,
                sort_key=lambda record: record.created_at,
                id_key=lambda record: f"{record.version:010d}",
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return ActionPolicyVersionListResponse(
            total=len(records), items=page, next_cursor=next_cursor
        )

    @app.put("/api/v1/policies/actions", response_model=ActionPolicyDocument)
    def update_action_policy(
        payload: ActionPolicyUpdateRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> ActionPolicyDocument:
        principal = require_admin(request)

        if not x_athenasec_csrf or not secrets.compare_digest(
            x_athenasec_csrf, principal.csrf_token
        ):
            raise HTTPException(status_code=403, detail="CSRF token required.")

        previous = action_policy_view(lambda: current_or_default(configured_action_policy_store))
        scopes = payload.authorized_block_targets
        if "authorized_block_targets" not in payload.model_fields_set:
            scopes = previous.authorized_block_targets
        ip_entries = payload.ip_entries if "ip_entries" in payload.model_fields_set else previous.ip_entries

        content = ActionPolicyContent(
            whitelist=payload.whitelist,
            blacklist=payload.blacklist,
            never_block=payload.never_block,
            never_isolate=payload.never_isolate,
            authorized_block_targets=scopes,
            ip_entries=ip_entries,
        )
        problems = validate_action_policy(content)

        if problems:
            record_policy_audit(
                principal, result="Failed", target="action-policy",
                event_type="action_policy_updated",
                detail={"base_version": payload.base_version, "error": "invalid", "problems": problems},
            )
            raise HTTPException(status_code=422, detail=problems)

        if content.authorized_block_targets is not None:
            content.authorized_block_targets = [
                canonical_enforcement_scope(value) for value in content.authorized_block_targets
            ]

        for entry in content.ip_entries:
            entry.value = canonical_enforcement_scope(entry.value)
            entry.reason = entry.reason.strip()

        for entry in (*content.never_block, *content.never_isolate):
            entry.value = canonical_protected_target(entry.value) or entry.value
            entry.required = False

        use_shared_transaction = (
            isinstance(configured_action_policy_store, PostgresActionPolicyStore)
            and isinstance(configured_operator_audit_store, PostgresOperatorAuditStore)
            and configured_action_policy_store.database_url == configured_operator_audit_store.database_url
        )

        try:
            manager = configured_action_policy_store.write_connection() if use_shared_transaction else nullcontext()
            with manager as connection:
                connection_option = {"connection": connection} if connection is not None else {}
                record = action_policy_view(
                    lambda: configured_action_policy_store.append_version(
                        base_version=payload.base_version,
                        content=content,
                        reason=payload.reason,
                        created_by=principal.operator_id,
                        **connection_option,
                    )
                )
                record_policy_audit(
                    principal, result="Success", target=f"action-policy-v{record.version}",
                    event_type="action_policy_updated",
                    connection=connection,
                    detail={
                        "base_version": payload.base_version,
                        "version": record.version,
                        "whitelist": [entry.action for entry in record.whitelist],
                        "blacklist": [entry.action for entry in record.blacklist],
                        "authorized_block_targets": record.authorized_block_targets,
                        "ip_entries": [entry.model_dump() for entry in record.ip_entries],
                        "disabled_whitelist": [entry.action for entry in record.whitelist if not entry.enabled],
                        "disabled_blacklist": [entry.action for entry in record.blacklist if not entry.enabled],
                        "disabled_never_block_count": sum(not entry.enabled for entry in record.never_block),
                        "disabled_never_isolate_count": sum(not entry.enabled for entry in record.never_isolate),
                        "never_block_count": len(record.never_block),
                        "never_isolate_count": len(record.never_isolate),
                        "reason": record.reason,
                        "enforced": True,
                    },
                )

        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="The policy store is unavailable.") from exc
        except ActionPolicyVersionConflict as exc:
            record_policy_audit(
                principal, result="Failed", target="action-policy",
                event_type="action_policy_updated",
                detail={
                    "base_version": payload.base_version,
                    "current_version": exc.current_version,
                    "error": "stale_version",
                },
            )
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Action policy version is stale: the latest version is "
                    f"{exc.current_version}, base_version was {payload.base_version}."
                ),
            ) from exc

        return record

    def record_policy_audit(principal, *, result, target, detail, event_type="policy_updated", connection=None):
        connection_option = {"connection": connection} if connection is not None else {}
        try:
            configured_operator_audit_store.append_event(
                actor_id=principal.operator_id,
                actor_role=principal.role,
                category="policy",
                action="update",
                target=target,
                result=result,
                event_type=event_type,
                detail=detail,
                **connection_option,
            )
        except OperatorAuditSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="The policy change was rolled back because its audit event could not be recorded." if connection is not None else (
                    "The policy change was stored but its audit event could not be "
                    "recorded: operator audit schema is not migrated. "
                    "Run alembic upgrade head."
                ),
            ) from exc

    def health_probes_in_use():
        nonlocal default_health_probes

        if health_probes is not None:
            return health_probes

        if default_health_probes is None:
            default_health_probes = default_probes()

        return default_health_probes

    def current_system_health():
        return build_system_health(
            probes=health_probes_in_use(),
            event_store=configured_health_event_store,
            now=health_module.utc_now(),
            started_at=health_started_at,
            version=app.version,
            response_mode=build_runtime_status()["response_mode"],
            persistence_backend=os.getenv(
                "ATHENASEC_PERSISTENCE_BACKEND", "postgres"
            ).strip().lower(),
            evidence_provider=os.getenv(
                "ATHENASEC_EVIDENCE_PROVIDER", "mock"
            ).strip().lower(),
        ).model_copy(update={"wazuh_workload": wazuh_health()})

    @app.get("/api/v1/system/health", response_model=SystemHealth)
    def system_health(
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
    ) -> SystemHealth:
        require_approval_identity(authorization, request=request)
        response.headers["Cache-Control"] = "no-store"

        return current_system_health()

    @app.get("/api/v1/system/events", response_model=HealthEventListResponse)
    def system_health_events(
        request: Request,
        severity: HealthSeverity | None = None,
        source: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = Query(default=DEFAULT_LIST_LIMIT, ge=1, le=MAX_LIST_LIMIT),
        cursor: str | None = None,
        authorization: str | None = Header(default=None),
    ) -> HealthEventListResponse:
        require_approval_identity(authorization, request=request)

        if since is not None:
            since = as_utc(since)
        if until is not None:
            until = as_utc(until)
        if since is not None and until is not None and since > until:
            raise HTTPException(status_code=400, detail="since must not be after until.")

        try:
            entries = configured_health_event_store.list_events(
                severity=severity, source=source, since=since, until=until,
            )
        except HealthSchemaNotReady as exc:
            raise HTTPException(
                status_code=503,
                detail="Health event schema is not migrated. Run alembic upgrade head.",
            ) from exc

        try:
            page, next_cursor = paginate(
                entries,
                sort_key=lambda event: event.occurred_at,
                id_key=lambda event: f"{event.event_id:020d}",
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return HealthEventListResponse(total=len(entries), items=page, next_cursor=next_cursor)

    @app.get(
        "/api/v1/runtime/status"
    )
    def runtime_status():
        return build_runtime_status()

    @app.get("/api/v1/response-capabilities")
    def response_capabilities(request: Request, authorization: str | None = Header(default=None)):
        require_approval_identity(authorization, request=request)
        return {"temporary_ip": temporary_ip_capability(current_runtime_control())}

    @app.get("/api/v1/response-capabilities/cortex/enrolled")
    def enrolled_cortex_capabilities(request: Request, authorization: str | None = Header(default=None)):
        require_approval_identity(authorization, request=request)
        if enrolled_runtime is None:
            return {"mode": "inactive", "reason": enrolled_unavailable, "assets": []}
        from app.services.cortex.enrolled_operation_catalogue import ROLE_OPERATIONS
        from app.services.cortex.enrolled_runtime import COLLECTION

        assets = []
        for asset in enrolled_runtime.dispatch.configuration.endpoints.values():
            operations = set().union(*(ROLE_OPERATIONS[role] for role in asset.roles))
            if enrolled_runtime.commissioning:
                operations.intersection_update(COLLECTION)
            assets.append({"agent_id": asset.agent_id, "asset_id": asset.asset_id,
                           "manager_local": asset.manager_local, "configured_operations": sorted(operations)})
        return {"mode": "commissioning" if enrolled_runtime.commissioning else "enabled",
                "execution_controls_allow": effective_execution_enabled(), "assets": assets}

    @app.get("/api/v1/response-capabilities/cortex")
    def cortex_responder_inventory(request: Request, authorization: str | None = Header(default=None)):
        require_approval_identity(authorization, request=request)
        return cortex_config.probe_ip_responder_inventory()

    @app.put(
        "/api/v1/runtime/control"
    )
    def update_runtime_control(
        request: RuntimeControlUpdateRequest,
        x_athenasec_operator_key: (
            str | None
        ) = Header(
            default=None
        ),
    ):
        require_operator_control_key(
            x_athenasec_operator_key
        )

        try:
            runtime_controls.update(
                response_mode=(
                    request.response_mode
                ),
                operator_execution_enabled=(
                    request
                    .operator_execution_enabled
                ),
                changed_by=(
                    request.changed_by
                ),
                reason=request.reason,
            )

        except ValueError as exc:
            raise HTTPException(
                status_code=409,
                detail=str(exc),
            ) from exc

        return build_runtime_status()

    @app.put("/api/v1/runtime/control/mode")
    def update_browser_response_mode(
        payload: BrowserResponseModeRequest,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ):
        principal = require_admin(request)
        if not x_athenasec_csrf or not secrets.compare_digest(x_athenasec_csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")
        try:
            if current_runtime_control().response_mode != payload.response_mode:
                runtime_controls.update(
                    response_mode=payload.response_mode,
                    changed_by=principal.operator_id,
                    reason="Response mode selected from the administrator console.",
                )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return build_runtime_status()

    @app.post("/api/v1/runtime/control/stop")
    def stop_runtime_execution(
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ):
        principal = require_admin(request)
        if not x_athenasec_csrf or not secrets.compare_digest(x_athenasec_csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")
        try:
            if current_runtime_control().operator_execution_enabled:
                runtime_controls.update(
                    operator_execution_enabled=False,
                    changed_by=principal.operator_id,
                    reason="Emergency stop requested from the administrator console.",
                )
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return build_runtime_status()

    @app.get(
        "/api/v1/runtime/control/history"
    )
    def runtime_control_history(
        x_athenasec_operator_key: (
            str | None
        ) = Header(
            default=None
        ),
    ):
        require_operator_control_key(
            x_athenasec_operator_key
        )

        return (
            configured_runtime_control_store
            .list_changes()
        )

    @app.get(
        "/health"
    )
    def health(response: Response):
        response.headers["X-AthenaSec-Wazuh-Archive"] = "1"
        return {
            "status": "ok",
            "service": "athenasec-agent",
        }

    @app.post(
        "/api/v1/analyze",
        response_model=InvestigationResponse,
    )
    def analyze_alert(
        alert: SecurityAlertInput,
        request: Request,
        authorization: str | None = Header(default=None),
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> InvestigationResponse:
        # Submitting an alert starts an investigation that can propose containment,
        # so it needs a signed-in person: a browser session (with the CSRF token,
        # as for every change) or an operator bearer token for scripts. Wazuh
        # uses its own route and ingest key.
        if SESSION_COOKIE_NAME in request.cookies:
            principal = require_web_session(request)

            if not x_athenasec_csrf or not secrets.compare_digest(
                x_athenasec_csrf, principal.csrf_token
            ):
                raise HTTPException(status_code=403, detail="CSRF token required.")

            if not principal.can_read_approvals:
                raise HTTPException(status_code=403, detail="Read permission required.")
        else:
            require_approval_identity(authorization)

        return run_investigation(
            alert
        )

    app.add_middleware(WazuhIntakeLimit)

    @app.post(
        "/api/v1/integrations/wazuh/alerts",
        response_model=InvestigationResponse,
    )
    def ingest_wazuh_alert(
        payload: dict[str, Any],
        x_athenasec_integration_key: (
            str | None
        ) = Header(
            default=None
        ),
        x_athenasec_wazuh_delivery: str | None = Header(default=None),
    ) -> InvestigationResponse:
        if not configured_wazuh_ingest_key:
            raise HTTPException(
                status_code=503,
                detail=(
                    "Wazuh ingestion is not configured."
                ),
            )

        provided_key = (
            x_athenasec_integration_key
            or ""
        )

        if not secrets.compare_digest(
            provided_key,
            configured_wazuh_ingest_key,
        ):
            raise HTTPException(
                status_code=401,
                detail=(
                    "Invalid Wazuh integration key."
                ),
            )

        if x_athenasec_wazuh_delivery == "durable":
            if not isinstance(store, PostgresInvestigationStore) or (
                os.getenv("ATHENASEC_RECOVERY_WORKER_ENABLED", "true").strip().lower() == "false"
            ):
                raise HTTPException(status_code=503, detail="Durable Wazuh processing is unavailable.")
            if not wazuh_admission_slots.acquire(blocking=False):
                raise HTTPException(status_code=503, detail="Durable intake capacity is occupied.",
                                    headers={"Retry-After": "2"})
            try:
                alert = parse_wazuh_alert(payload)
                observed_at, priority = wazuh_schedule_fields(alert)
                _, inserted, _ = store.record_wazuh_receipt(
                    alert.alert_id, payload, ready=True, event_at=observed_at, priority=priority,
                )
                if inserted:
                    if observed_at is not None:
                        with workload_lock:
                            workload_counters["latest_delivery_latency_ms"] = max(
                                0, round((datetime.now(timezone.utc) - observed_at).total_seconds() * 1000),
                            )
                    wazuh_fifo_worker.notify()
                    if priority >= 12:
                        wazuh_urgent_worker.notify()
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except psycopg.Error as exc:
                raise HTTPException(status_code=503, detail="Wazuh receipt storage is unavailable.") from exc
            finally:
                wazuh_admission_slots.release()
            return Response(
                content=json.dumps({"alert_id": alert.alert_id, "receipt": "durable"}),
                media_type="application/json",
                status_code=202,
            )

        return receive_wazuh_delivery(payload)

    def receive_wazuh_delivery(payload, *, automatic=False):
        try:
            alert = parse_wazuh_alert(payload)
            if isinstance(store, PostgresInvestigationStore):
                if not automatic:
                    observed_at, priority = wazuh_schedule_fields(alert)
                    payload, _, completed = store.record_wazuh_receipt(
                        alert.alert_id, payload, event_at=observed_at, priority=priority,
                    )
                    if completed:
                        if retained := store.get_archived_wazuh_response(alert.alert_id):
                            return retained
                        if existing := store.get(alert.alert_id):
                            return existing
                    alert = parse_wazuh_alert(payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="Wazuh receipt storage is unavailable.") from exc

        if host := native_manager_host(alert.metadata, firewall_hostname):
            alert.metadata["observed_enforcement_host"] = host
            alert.metadata["native_observation_kind"] = "journal"
        elif host := native_kernel_host(alert.metadata, firewall_hostname):
            alert.metadata["observed_enforcement_host"] = host
            alert.metadata["native_observation_kind"] = "kernel"
        scope = wazuh_event_scope(alert.metadata)
        correlation_key = json.dumps(scope or alert.alert_id)
        lock = wazuh_ingest_slots[ingest_lock_bucket(correlation_key)]
        if not wazuh_work_slots.acquire(blocking=False):
            if automatic:
                return None
            raise HTTPException(status_code=503, detail="Investigation capacity is occupied.")
        if not lock.acquire(blocking=False):
            wazuh_work_slots.release()
            if automatic:
                return None
            raise HTTPException(status_code=503, detail="Related ingestion is in progress.")
        try:
            lock_context = (
                store.try_wazuh_ingest_lock(correlation_key)
                if isinstance(store, PostgresInvestigationStore) else nullcontext(True)
            )
            with lock_context as acquired:
                if not acquired:
                    if automatic:
                        return None
                    raise HTTPException(status_code=503, detail="Related ingestion is in progress.")
                if automatic:
                    if not store.claim_wazuh_recovery(alert.alert_id):
                        return None
                elif isinstance(store, PostgresInvestigationStore):
                    if not store.update_wazuh_receipt(alert.alert_id):
                        if retained := store.get_archived_wazuh_response(alert.alert_id):
                            return retained
                        if existing := store.get(alert.alert_id):
                            return existing
                response = process_wazuh_event(alert, payload, scope)
                if isinstance(store, PostgresInvestigationStore):
                    store.update_wazuh_receipt(
                        alert.alert_id,
                        completed=True,
                        acknowledgement=response if response.status == "correlated" else None,
                    )
                with workload_lock:
                    workload_counters["processed_receipts"] += 1
                    when, _ = wazuh_schedule_fields(alert)
                    if when is not None:
                        workload_counters["latest_processing_age_ms"] = max(
                            0, round((datetime.now(timezone.utc) - when).total_seconds() * 1000),
                        )
                return response
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="Wazuh ingestion storage is unavailable.") from exc
        finally:
            lock.release()
            wazuh_work_slots.release()

    @app.post("/api/v1/integrations/wazuh/retry-pending")
    def retry_wazuh_deliveries(
        request: Request,
        limit: int = Query(default=1, ge=1, le=10),
        x_athenasec_csrf: str | None = Header(default=None),
    ):
        principal = require_admin(request)
        if not x_athenasec_csrf or not secrets.compare_digest(x_athenasec_csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")
        if not isinstance(store, PostgresInvestigationStore) or not configured_wazuh_ingest_key:
            raise HTTPException(status_code=503, detail="Durable Wazuh intake is unavailable.")
        try:
            receipts = store.pending_wazuh_receipts(limit)
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="Wazuh receipt storage is unavailable.") from exc

        completed = 0
        for (payload,) in receipts:
            try:
                receive_wazuh_delivery(payload)
            except HTTPException:
                continue
            completed += 1
        record_operator_event(
            principal, category="incident", action="retry", target="Wazuh receipts",
            event_type="wazuh_receipt_retry", detail={"selected": len(receipts), "completed": completed},
        )
        return {"selected": len(receipts), "completed": completed}

    def ingest_lock_bucket(correlation_key):
        return hash(correlation_key) % len(wazuh_ingest_slots)

    def wazuh_schedule_fields(alert):
        value = alert.metadata.get("timestamp")
        try:
            observed = datetime.fromisoformat(value)
            if observed.tzinfo is None:
                observed = None
        except (TypeError, ValueError):
            observed = None
        priority = alert.metadata.get("rule_level")
        return observed, min(15, max(0, priority)) if type(priority) is int else 0

    lane_previous_scope = {False: None, True: None}
    lane_prefer_different = {False: False, True: False}

    def run_wazuh_tick(*, urgent_only):
        if not isinstance(store, PostgresInvestigationStore) or not configured_wazuh_ingest_key:
            return {"status": "inactive"}
        failed = False
        candidates = []
        for (payload,) in store.scheduled_wazuh_receipts(urgent_only=urgent_only):
            try:
                parsed = parse_wazuh_alert(payload)
                scope = wazuh_event_scope(parsed.metadata) or parsed.alert_id
            except (ValueError, TypeError, KeyError):
                scope = None
            candidates.append((scope, payload))
        # Half the selections favor chronological progress. On alternate
        # selections give another ready scope in the bounded window a turn.
        if lane_prefer_different[urgent_only]:
            last = lane_previous_scope[urgent_only]
            candidates.sort(key=lambda row: row[0] == last)
        for scope, payload in candidates:
            try:
                if receive_wazuh_delivery(payload, automatic=True) is not None:
                    lane_previous_scope[urgent_only] = scope
                    lane_prefer_different[urgent_only] = not lane_prefer_different[urgent_only]
                    return {"status": "ok", "drain": True}
            except Exception as exc:
                with workload_lock:
                    workload_counters["processing_failures"] += 1
                logging.getLogger(__name__).warning("Wazuh scheduled delivery failed: %s", type(exc).__name__)
                failed = True
        return {"status": "degraded" if failed else "ok"}

    def dispatch_planned_automatic_block(responses, planned):
        def withhold(reason):
            return responses.transition_automatic_block(planned, planned.model_copy(update={
                "status": "blocked", "dispatch_note": reason,
            }))

        now = datetime.now(timezone.utc)
        if not timedelta(0) <= now - planned.created_at < timedelta(minutes=2):
            return withhold("The scheduled authorization expired. A fresh investigation is required.")
        action = responses.get_proposed_action(planned.proposed_action_id)
        decision = responses.get_policy_decision(planned.scheduling_decision_id)
        if (action is None or decision is None or action.action_type != "block_ip"
                or action.target_type != "ip" or action_binding_pin(action)
                or decision.outcome != "AUTO_ALLOWED" or planned.approval_id is not None
                or decision.proposed_action_id != action.proposed_action_id
                or decision.incident_id != action.incident_id or action.incident_id != planned.incident_id
                or decision.decided_at != planned.created_at):
            return withhold("The scheduled action no longer matches its saved authorization.")
        revision = store.get_incident_investigation(action.investigation_id)
        snapshot = store.get(revision.primary_alert_id) if revision is not None else None
        if snapshot is None:
            # A receipt restart can still finish persisting this investigation.
            return False
        if (snapshot.investigation_id != action.investigation_id
                or snapshot.incident_id != action.incident_id
                or not snapshot.analysis_verification or not snapshot.analysis_verification.verified
                or not any(record.model_dump(exclude={"decided_at"}) == decision.model_dump(exclude={"decided_at"})
                           for record in snapshot.action_policy_decisions)
                or not any(record.model_dump(exclude={"proposed_at"}) == action.model_dump(exclude={"proposed_at"})
                           for record in snapshot.proposed_actions)):
            return withhold("The saved investigation does not verify the scheduled authorization.")
        origin = block_origin(action)
        if (origin is None or origin.source != "wazuh"
                or not -timedelta(seconds=30) <= now - origin.observed_at < timedelta(minutes=5)):
            return withhold("A current Wazuh observation is required for automatic containment.")
        if not effective_execution_enabled():
            return withhold("Current runtime controls withhold automatic containment.")
        if responses.get_response_action(planned.response_action_id) != planned:
            return False
        coordinator = configured_target_coordinator
        if not isinstance(coordinator, PostgresTargetOperationCoordinator) or coordinator.database_url != responses.database_url:
            return withhold("Durable target coordination is unavailable.")

        def check_under_target_lock():
            moment = datetime.now(timezone.utc)
            if (not timedelta(0) <= moment - planned.created_at < timedelta(minutes=2)
                    or not -timedelta(seconds=30) <= moment - origin.observed_at < timedelta(minutes=5)):
                return False, "Authorization or native evidence expired before dispatch."
            if not effective_execution_enabled() or action_policy_in_force().version != decision.action_policy_version:
                return False, "Runtime controls or the active action policy changed before dispatch."
            if responses.get_response_action(planned.response_action_id) != planned:
                return True, "The same action is already being handled."
            queued = False
            for target, response_id, status, created, has_job, expiry, approval in responses.containment_history(
                incident_id=action.incident_id, proposed_action_id=action.proposed_action_id,
            ):
                try:
                    overlaps = containment_targets_overlap(target, action.target)
                except (TypeError, ValueError):
                    return False, "Earlier containment identity requires review."
                if not overlaps:
                    continue
                if expiry == "COMPLETED":
                    return False, "Previous containment was restored. Automatic reapplication requires a new incident or operator review."
                if has_job or status in {"started", "completed", "failed"} or expiry is not None:
                    return False, "Earlier containment was attempted or remains unresolved. Review its execution and restoration state."
                if response_id and status == "planned" and (created, response_id) < (
                    planned.created_at, planned.response_action_id,
                ):
                    queued = True
                if approval:
                    queued = True
            if queued:
                return True, "An earlier response or exact-action approval is pending for this target."
            return False, None

        outcome = run_structured_action_runtime(
            proposed_action=action, policy_decision=decision, pre_dispatch_check=check_under_target_lock,
        )
        if outcome.outcome == "deferred":
            if outcome.dispatch_block_reason and outcome.dispatch_block_reason != planned.dispatch_note:
                responses.transition_automatic_block(planned, planned.model_copy(update={
                    "dispatch_note": outcome.dispatch_block_reason,
                }))
            return False
        if outcome.outcome in {"blocked", "shadowed"}:
            reason = outcome.dispatch_block_reason or (
                outcome.incident_case.reason if outcome.incident_case is not None
                else "Current execution safeguards withheld Cortex dispatch."
            )
            withhold(reason)
        return responses.get_response_action(planned.response_action_id) != planned

    automatic_response_cursor = None

    def run_automatic_response_tick():
        nonlocal automatic_response_cursor
        responses = configured_incident_response_store
        if not isinstance(responses, PostgresIncidentResponseStore):
            return {"status": "inactive"}
        batch_size = 4
        plans = responses.planned_automatic_blocks(limit=batch_size + 1, after=automatic_response_cursor)
        more = len(plans) > batch_size
        plans = plans[:batch_size]
        # Continue past a full batch of deferred actions without spinning at the end.
        automatic_response_cursor = (plans[-1].created_at, plans[-1].response_action_id) if more else None
        dispositioned = failures = 0
        for plan in plans:
            try:
                dispositioned += dispatch_planned_automatic_block(responses, plan)
            except Exception as exc:
                failures += 1
                logging.getLogger(__name__).warning("Scheduled Cortex review failed: %s", type(exc).__name__)
        return {
            "status": "degraded" if failures else "ok",
            "pending_sample": len(plans), "dispositioned": dispositioned,
            "failures": failures, "drain": more or bool(dispositioned),
        }

    def run_recovery_tick():
        wazuh_enabled = isinstance(store, PostgresInvestigationStore) and configured_wazuh_ingest_key
        responses = configured_incident_response_store
        expiry = configured_containment_expiry_store
        coordinator = configured_target_coordinator
        cortex_enabled = (
            not console_only
            and not cortex_configuration_invalid
            and isinstance(responses, PostgresIncidentResponseStore)
            and isinstance(expiry, PostgresContainmentExpiryStore)
            and isinstance(coordinator, PostgresTargetOperationCoordinator)
            and responses.database_url == expiry.database_url == coordinator.database_url
        )
        counts = {"wazuh_attempted": 0, "wazuh_failed": 0, "wazuh_exhausted": 0,
                  "cortex_reviewed": 0, "cortex_unknown": 0, "cortex_failed": 0}
        if cortex_enabled:
            try:
                for action in responses.cortex_recovery_candidates(
                    before=datetime.now(timezone.utc) - timedelta(minutes=5), limit=1,
                ):
                    outcome = reconcile_cortex_action(
                        store=responses, expiry_store=expiry, coordinator=coordinator,
                        verifier=configured_structured_action_verifier, candidate=action,
                        executor=configured_structured_action_executor,
                        rollback_executor=configured_structured_rollback_executor,
                    )
                    counts["cortex_reviewed"] += outcome is not None
                counts["cortex_unknown"] = responses.count_unknown_cortex_reconciliations()
            except Exception as exc:
                counts["cortex_failed"] += 1
                logging.getLogger(__name__).warning("Cortex recovery tick failed: %s", type(exc).__name__)
        if enrolled_runtime is not None:
            try:
                counts["cortex_failed"] += enrolled_runtime.reconcile(responses) or 0
            except Exception as exc:
                counts["cortex_failed"] += 1
                logging.getLogger(__name__).warning("Enrolled Cortex recovery tick failed: %s", type(exc).__name__)
        failed = any(counts[key] for key in ("wazuh_failed", "wazuh_exhausted", "cortex_failed", "cortex_unknown"))
        counts["status"] = "degraded" if failed else "ok" if wazuh_enabled or cortex_enabled else "inactive"
        return counts

    recovery_worker = RecoveryLoop(run_recovery_tick)
    automatic_response_worker = RecoveryLoop(run_automatic_response_tick)
    wazuh_fifo_worker = RecoveryLoop(lambda: run_wazuh_tick(urgent_only=False), interval=1)
    wazuh_urgent_worker = RecoveryLoop(lambda: run_wazuh_tick(urgent_only=True), interval=1)
    workload_snapshot = {"status": "starting"}
    workload_sampled = -10.0
    workload_sample_lock = Lock()

    def wazuh_health():
        nonlocal workload_sampled, workload_snapshot
        if not isinstance(store, PostgresInvestigationStore) or not configured_wazuh_ingest_key:
            return {"status": "inactive"}
        if recovery_worker.state["status"] == "disabled":
            return {"status": "disabled"}
        if monotonic() - workload_sampled >= 5 and workload_sample_lock.acquire(blocking=False):
            try:
                if monotonic() - workload_sampled >= 5:
                    queue = store.wazuh_workload()
                    overload = queue["pending_receipts"] >= 100 or (
                        queue["pending_receipts"] > 0 and queue["oldest_pending_seconds"] >= 300
                    )
                    impaired = queue["exhausted_receipts"] or any(
                        worker.state["status"] == "degraded"
                        for worker in (wazuh_fifo_worker, wazuh_urgent_worker)
                    )
                    workload_snapshot = {
                        "status": "overloaded" if overload else "degraded" if impaired else "ok",
                        **queue,
                    }
                    workload_sampled = monotonic()
            except psycopg.Error:
                workload_snapshot = {"status": "unavailable"}
                workload_sampled = monotonic()
            finally:
                workload_sample_lock.release()
        with workload_lock:
            return {**workload_snapshot, **workload_counters, **inference_load()}

    @app.get("/health/recovery")
    def recovery_health():
        workload = wazuh_health()
        cortex = recovery_worker.state
        status = workload["status"] if workload["status"] in {"overloaded", "unavailable"} else (
            "degraded" if workload["status"] == "degraded" or cortex["status"] == "degraded"
            else cortex["status"]
        )
        scheduler = automatic_response_worker.state
        if scheduler["status"] == "degraded" and status in {"ok", "inactive"}:
            status = "degraded"
        return {**cortex, "status": status, "wazuh_workload": workload,
                "automatic_response_schedule": scheduler,
                "wazuh_exhausted": workload.get("exhausted_receipts", 0),
                "wazuh_attempted": workload.get("processed_receipts", 0),
                "wazuh_failed": workload.get("processing_failures", 0)}

    wazuh_ingest_slots = tuple(Lock() for _ in range(32))
    wazuh_work_slots = BoundedSemaphore(4)
    wazuh_admission_slots = BoundedSemaphore(8)

    def process_wazuh_event(alert, payload, scope):
        existing = store.get(alert.alert_id)
        if existing is not None and existing.original_wazuh_event is not None and existing.incident_id is None:
            return existing
        # Known Wazuh housekeeping events (manager startup) are recorded without ML or the
        # agent, and never lead to a response (Daniel, semi-main)
        from app.services.cortex.enrolled_relay import LOCAL_RECEIPT_PATH, RECEIPT_PATH
        metadata = alert.metadata
        agent_id = metadata.get("agent_id")
        receipt_location = LOCAL_RECEIPT_PATH if agent_id == "000" else RECEIPT_PATH
        dedicated_receipt = (
            metadata.get("location") == receipt_location
            and "athenasec_enrolled_endpoint_receipt" in (metadata.get("rule_groups") or [])
            and isinstance(agent_id, str)
        )
        dedicated_journal = (
            agent_id == "000"
            and metadata.get("location") == "/var/lib/athenasec/endpoint/manager-local/wazuh-journal-observations.jsonl"
            and "athenasec_enrolled_endpoint_receipt" in (metadata.get("rule_groups") or [])
        )
        if enrolled_runtime is not None and is_manager_target_observation(alert, enrolled_runtime.asset(alert)):
            operational_reason = "athenasec_enrolled_target_observation"
        elif dedicated_journal:
            operational_reason = "athenasec_enrolled_journal"
        elif dedicated_receipt:
            operational_reason = "athenasec_enrolled_receipt"
        else:
            operational_reason = operational_event_reason(alert)

        if operational_reason is not None:
            investigation = build_operational_event_investigation(
                alert=alert,
                reason=operational_reason,
            )
            investigation = investigation.model_copy(update={"original_wazuh_event": payload})
            store.save(investigation)
            save_audit_event(
                alert_id=alert.alert_id,
                event_type="investigation_created",
                message="Wazuh operational event handled without ML.",
                details={
                    "operational_reason": operational_reason,
                    "rule_id": alert.metadata.get("rule_id"),
                    "decision_source": "deterministic",
                    "ml_inference_skipped": True,
                    "response_allowed": False,
                },
            )
            return investigation

        kind = ssh_authentication_kind(metadata) if scope and scope[0] == "ssh_authentication_failure" else None
        authentication_success = is_authentication_success(metadata)
        if configured_ml_classifier is None and kind is None and not authentication_success:
            return run_investigation(alert, original_wazuh_event=payload)

        try:
            prediction = (
                configured_ml_classifier.classify(alert) if configured_ml_classifier is not None
                else AttackPrediction(classification="unknown", confidence=0.0, model_version="unavailable")
            )
            ml_error = None
        except Exception as exc:
            prediction = AttackPrediction(classification="unknown", confidence=0.0, model_version="unavailable")
            ml_error = str(exc)

        if kind in {"individual", "supporting"}:
            metadata["event_ml_prediction"] = prediction.model_dump(mode="json")
            metadata["normalized_security_classification"] = "unknown"
            return ingest_correlated_wazuh_alert(
                alert, prediction.model_copy(update={"classification": "unknown", "confidence": 0.0}),
                ml_error, payload, scope, evidence_only=True,
            )

        if kind == "aggregate" and prediction.classification in {"privilege_misuse", "privilege_escalation", "unknown"} and any(
            item == "T1110" or item.startswith("T1110.")
            for item in (metadata.get("mitre_ids") or ()) if isinstance(item, str)
        ):
            metadata["event_ml_prediction"] = prediction.model_dump(mode="json")
            metadata["normalized_security_classification"] = "brute_force"
            prediction = prediction.model_copy(update={"classification": "brute_force", "confidence": 0.0})

        if alert.metadata.get("network_observation") and (
            "athenasec_network" in (alert.metadata.get("rule_groups") or [])
        ):
            return ingest_correlated_wazuh_alert(alert, prediction, ml_error, payload, scope)

        if authentication_success or (
            scope is not None and scope[0] == "ssh_authentication_failure" and prediction.classification == "benign"
        ):
            return ingest_correlated_wazuh_alert(alert, prediction, ml_error, payload, scope, attach_only=True)

        if (
            prediction.classification
            == "benign"
            and ml_error is None
        ):
            return (
                run_benign_wazuh_investigation(
                    alert=alert,
                    prediction=prediction,
                    original_wazuh_event=payload,
                )
            )

        return ingest_correlated_wazuh_alert(alert, prediction, ml_error, payload, scope)

    def coalesced_reassessment(baseline, current, previous, count):
        old = baseline.metadata
        new = current.metadata
        if is_authentication_success(new) and not is_authentication_success(old):
            return "A matching successful SSH authentication was recorded"
        level, previous_level = new.get("rule_level"), old.get("rule_level")
        if type(level) is int and type(previous_level) is int and level > previous_level:
            return "Higher Wazuh rule level"
        old_class = old.get("normalized_security_classification") or (old.get("event_ml_prediction") or {}).get("classification")
        new_class = new.get("normalized_security_classification") or (new.get("event_ml_prediction") or {}).get("classification")
        if old_class in {"unknown", "benign"} and new_class not in {None, "unknown", "benign"}:
            return "The event classification became more specific"
        previous_count = previous.correlation_delivery_count
        if count - previous_count >= max(10, previous_count):
            return "The volume of correlated detections materially increased"
        return None

    def ingest_correlated_wazuh_alert(
        alert, prediction, ml_error, original_event, scope, *, attach_only=False, evidence_only=False,
    ):
        def retain_unattached_alert():
            if not is_authentication_success(alert.metadata):
                return run_benign_wazuh_investigation(
                    alert=alert, prediction=prediction, original_wazuh_event=original_event,
                )
            investigation = build_operational_event_investigation(
                alert=alert, reason="wazuh_ssh_authentication_success",
            ).model_copy(update={
                "original_wazuh_event": original_event,
                "ml_prediction": prediction,
                "ml_error": ml_error,
            })
            store.save(investigation)
            save_audit_event(
                alert_id=alert.alert_id, event_type="investigation_created",
                message="An SSH authentication success was retained as evidence.",
                details={"operational_reason": "wazuh_ssh_authentication_success", "response_allowed": False},
            )
            return investigation

        window = timedelta(minutes=configuration_in_force().correlation_window_minutes)
        transaction = store.atomic_correlation() if isinstance(store, PostgresInvestigationStore) else nullcontext()
        with transaction:
            correlation = correlate_or_create_incident(
                alert=alert,
                prediction=prediction,
                match_classification="brute_force" if attach_only else None,
                store=store,
                original_event=original_event,
                require_scope=True,
                window=window,
                attach_only=attach_only,
            )

        if correlation is None:
            return retain_unattached_alert()

        if correlation.duplicate_alert:
            save_incident_audit_event(
                incident_id=(
                    correlation
                    .incident
                    .incident_id
                ),
                event_type=(
                    "duplicate_alert_received"
                ),
                entity_type="alert",
                entity_id=alert.alert_id,
                message=(
                    "Duplicate Wazuh alert "
                    "was received."
                ),
                details={
                    "classification": (
                        prediction
                        .classification
                    ),
                    "correlation_score": (
                        correlation
                        .correlation_score
                    ),
                    "correlation_reasons": (
                        correlation
                        .correlation_reasons
                    ),
                },
            )

            existing_investigation = (
                store.get(
                    alert.alert_id
                )
            )

            if (
                existing_investigation
                is not None
            ):
                return (
                    existing_investigation
                )

        else:
            if (
                correlation
                .created_new_incident
            ):
                event_type = (
                    "incident_created"
                )

                entity_type = (
                    "incident"
                )

                entity_id = (
                    correlation
                    .incident
                    .incident_id
                )

                message = (
                    "A new incident was "
                    "created for the Wazuh alert."
                )

            else:
                event_type = (
                    "alert_correlated"
                )

                entity_type = "alert"

                entity_id = (
                    alert.alert_id
                )

                message = (
                    "Wazuh alert was correlated "
                    "to an existing incident."
                )

            save_incident_audit_event(
                incident_id=(
                    correlation
                    .incident
                    .incident_id
                ),
                event_type=event_type,
                entity_type=entity_type,
                entity_id=entity_id,
                message=message,
                details={
                    "classification": (
                        prediction
                        .classification
                    ),
                    "correlation_score": (
                        correlation
                        .correlation_score
                    ),
                    "correlation_reasons": (
                        correlation
                        .correlation_reasons
                    ),
                },
            )

        if alert.metadata.get("network_observation") and (
            "athenasec_network" in (alert.metadata.get("rule_groups") or [])
        ):
            record = build_operational_event_investigation(
                alert=alert, reason="wazuh_network_observation",
            ).model_copy(update={
                "incident_id": correlation.incident.incident_id,
                "original_wazuh_event": original_event,
                "ml_prediction": prediction,
                "ml_error": ml_error,
            })
            store.save(record)
            return record

        if evidence_only:
            record = build_operational_event_investigation(
                alert=alert, reason="wazuh_ssh_supporting_evidence",
            ).model_copy(update={
                "incident_id": correlation.incident.incident_id,
                "original_wazuh_event": original_event,
                "ml_prediction": AttackPrediction.model_validate(alert.metadata["event_ml_prediction"]),
                "ml_error": ml_error,
            })
            store.save(record)
            return record

        reassessment = False
        previous_id = None
        revision_reason = None
        delivery_count = correlation.profile.delivery_count if scope is not None else None
        records = None
        if scope is not None and not correlation.created_new_incident:
            incident_id = correlation.incident.incident_id
            for previous in reversed(store.list_incident_investigations(incident_id)):
                anchor = store.get(previous.primary_alert_id)
                if (
                    anchor is not None
                    and (
                        (previous.status == "complete" and not previous.budget_exhausted)
                        or previous.previous_investigation_id is not None
                        or (delivery_count is not None and previous.correlation_delivery_count is not None)
                    )
                    and wazuh_event_scope(anchor.alert_metadata) == scope
                ):
                    baseline = store.get_incident_alert(previous.primary_alert_id)
                    if baseline is not None and delivery_count is not None and previous.correlation_delivery_count:
                        reason = coalesced_reassessment(baseline, correlation.alert, previous, delivery_count)
                    elif baseline is not None:
                        records = store.list_incident_alerts(incident_id) if delivery_count is None else (
                            store.recent_incident_evidence(incident_id, limit=32)
                        )
                        reason = material_change(baseline, correlation.alert, records, previous=previous)
                    else:
                        reason = None
                    if reason is not None:
                        previous_id = previous.investigation_id
                        revision_reason = reason
                        reassessment = attach_only or bool(
                            anchor.analysis_verification and anchor.analysis_verification.verified
                        ) or bool(anchor.proposed_actions)
                        save_incident_audit_event(
                            incident_id=incident_id,
                            event_type="investigation_reassessment_requested",
                            entity_type="alert",
                            entity_id=alert.alert_id,
                            message=reason,
                            details={"previous_investigation_id": previous.investigation_id},
                        )
                        break
                    # The stored investigation and responses stay on the primary alert.
                    with workload_lock:
                        workload_counters["correlated_without_investigation"] += 1
                    return anchor.model_copy(update={
                        "alert_id": alert.alert_id,
                        "alert_metadata": alert.metadata,
                        "original_wazuh_event": original_event,
                        "status": "correlated",
                        "execution_result": None,
                    })

        if attach_only and previous_id is None:
            return retain_unattached_alert()
        if records is None:
            records = (
                store.recent_incident_evidence(correlation.incident.incident_id)
                if delivery_count is not None else store.list_incident_alerts(correlation.incident.incident_id)
            )
        elif delivery_count is not None:
            records = records[-9:]
        return run_investigation(
            alert,
            incident_id=(
                correlation
                .incident
                .incident_id
            ),
            ml_prediction=prediction,
            ml_error=ml_error,
            original_wazuh_event=original_event,
            reassessment=reassessment,
            previous_investigation_id=previous_id,
            revision_reason=revision_reason,
            incident_evidence=records,
            correlation_delivery_count=delivery_count,
        )

    class IncidentEvidencePage(BaseModel):
        total: int
        attempt_summary: dict[str, int | str | None] | None = None
        logical_network_observation_count: int = 0
        recorded_wazuh_redelivery_count: int | None = None
        items: list[IncidentAlertRecord]
        next_cursor: str | None

    @app.get("/api/v1/incidents/{incident_id}/evidence", response_model=IncidentEvidencePage)
    def list_incident_evidence(
        incident_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        limit: int = Query(default=50, ge=1, le=100),
        cursor: str | None = None,
    ):
        require_approval_identity(authorization, request=request)
        if store.get_incident(incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident was not found.")
        records = store.list_incident_alerts(incident_id)
        try:
            items, next_cursor = paginate(
                records,
                sort_key=lambda item: item.observed_at,
                id_key=lambda item: item.alert_id,
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return IncidentEvidencePage(
            total=len(records), items=items, next_cursor=next_cursor,
            attempt_summary=authentication_attempt_summary(records),
            logical_network_observation_count=summarize_detections(records)["logical_network_observation_count"],
            recorded_wazuh_redelivery_count=(
                store.count_incident_wazuh_redeliveries(incident_id)
                if isinstance(store, PostgresInvestigationStore) else None
            ),
        )

    @app.get("/api/v1/incidents/{incident_id}/report")
    def get_incident_report(
        incident_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ):
        require_approval_identity(authorization, request=request)
        return build_incident_report(incident_id)

    @app.get("/api/v1/incidents/{incident_id}/report/versions", response_model=list[ReportVersion])
    def list_incident_report_versions(
        incident_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ):
        require_approval_identity(authorization, request=request)
        if store.get_incident(incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident was not found.")
        return store.report_history.versions(incident_id, limit)

    @app.get("/api/v1/incidents/{incident_id}/report/versions/{version}", response_model=ReportSnapshot)
    def get_incident_report_version(
        incident_id: str,
        request: Request,
        version: int = Path(ge=1),
        authorization: str | None = Header(default=None),
    ):
        require_approval_identity(authorization, request=request)
        snapshot = store.report_history.get(incident_id, version)
        if snapshot is None:
            raise HTTPException(status_code=404, detail="Incident report version was not found.")
        return snapshot

    @app.post("/api/v1/incidents/{incident_id}/report/versions", response_model=ReportSnapshot)
    def capture_incident_report_version(
        incident_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        x_athenasec_csrf: str | None = Header(default=None),
    ):
        principal = (
            require_browser_change(request, x_athenasec_csrf)
            if SESSION_COOKIE_NAME in request.cookies
            else require_approval_identity(authorization, request=request)
        )
        return store.report_history.capture(
            incident_id, principal.operator_id, lambda: build_incident_report(incident_id),
        )

    def build_incident_report(incident_id: str):
        incident = store.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident was not found.")

        revisions = []
        for revision in store.list_incident_investigations(incident_id):
            summary = store.get(revision.primary_alert_id)
            if summary is not None and summary.investigation_id == revision.investigation_id and summary.incident_id == incident_id:
                revisions.append({
                    "investigation_id": revision.investigation_id,
                    "alert_id": revision.primary_alert_id,
                    "started_at": as_utc(revision.started_at),
                    "status": revision.status,
                    "previous_investigation_id": revision.previous_investigation_id,
                    "revision_reason": revision.revision_reason,
                    "evidence_alert_ids": revision.evidence_alert_ids,
                    "ml_prediction": summary.ml_prediction,
                    "ai_classification": summary.analysis.classification,
                    "analysis_verification": summary.analysis_verification,
                    "incident_risk": summary.risk_assessment,
                    "evidence_references": [record.evidence_id for record in summary.evidence_records],
                    "recommendation": summary.response_proposal,
                    "proposed_actions": [{
                        "proposed_action_id": action.proposed_action_id,
                        "action_type": action.action_type,
                        "target": action.target,
                        "proposed_at": as_utc(action.proposed_at),
                    } for action in summary.proposed_actions],
                    "action_risk_assessments": summary.action_risk_assessments,
                    "policy_decisions": summary.action_policy_decisions,
                })

        if enrolled_runtime is not None:
            endpoint_rows = enrolled_runtime.state.batch(
                (action["proposed_action_id"] for revision in revisions for action in revision["proposed_actions"]),
                incident_id=incident_id,
            )
            for revision in revisions:
                for action in revision["proposed_actions"]:
                    action_id = action["proposed_action_id"]
                    status = enrolled_runtime.report_status(
                        endpoint_rows.get(action_id), action_id=action_id,
                        investigation_id=revision["investigation_id"],
                    )
                    if status is not None:
                        action["enrolled_response"] = status

        timeline = sorted(
            configured_audit_store.list_incident_events(incident_id=incident_id),
            key=lambda event: (event.timestamp, event.audit_id),
        )
        return {
            "incident_id": incident_id,
            "title": incident.title,
            "status": incident.status,
            "detections": summarize_detections(store.list_incident_alerts(incident_id)),
            "investigation_revisions": revisions,
            "responses": build_response_runs(incident_id=incident_id),
            "timeline": [{
                "audit_id": event.audit_id,
                "event_type": event.event_type,
                "entity_id": event.entity_id,
                "at": as_utc(event.timestamp),
                "message": event.message,
            } for event in timeline],
        }

    @app.get(
        "/api/v1/alerts",
        response_model=AlertQueueResponse | AlertListResponse,
    )
    def list_alerts(
        request: Request,
        status: str | None = None,
        classification: AttackClassification | None = None,
        since: datetime | None = None,
        group_by_incident: bool = False,
        include_low_priority: bool = False,
        order: Literal["recent", "oldest", "highest_risk", "lowest_risk"] = "recent",
        analyst_status: Literal["open", "closed"] | None = None,
        risk_band: Literal["low", "medium", "high", "critical"] | None = None,
        attack_group: Literal["brute_force", "privilege", "other", "command_and_control"] | None = None,
        search: str = Query(default="", max_length=250),
        limit: int = Query(
            default=DEFAULT_LIST_LIMIT,
            ge=1,
            le=MAX_LIST_LIMIT,
        ),
        cursor: str | None = None,
        authorization: str | None = Header(default=None),
    ) -> AlertQueueResponse | AlertListResponse:
        require_approval_identity(authorization, request=request)

        entries = store.list_alerts(
            status=status,
            classification=classification,
            since=since,
        )

        queue_counts = None
        if group_by_incident:
            minimum = configuration_in_force().minimum_alert_display_risk
            term = search.strip()
            related = None
            exact_incident = None
            if term.casefold().startswith("inv-"):
                related = store.get_incident_investigation(term.upper())
            elif term.casefold().startswith("case-"):
                related = configured_incident_response_store.get_incident_case(term.upper())
            elif term.casefold().startswith("inc-"):
                incident = store.get_incident(term.upper())
                exact_incident = incident.incident_id if incident is not None else None
            elif term:
                related = store.get_incident_alert(term) or store.get_incident_alert(term.upper())
            if related is not None:
                exact_incident = related.incident_id
            entries = list(incident_queue(
                with_alert_workflow(entries), store.incident_detection_activity(),
                term.casefold(), exact_incident=exact_incident,
            ))
            if not include_low_priority:
                entries = [
                    entry for entry in entries if entry.classification != "benign" and (
                        entry.risk_assessment.score >= minimum
                        or (entry.incident_id is not None and entry.analyst_status == "open")
                    )
                ]
            if risk_band is not None:
                entries = [entry for entry in entries if entry.risk_assessment.band == risk_band]
            if attack_group is not None:
                categories = {
                    "brute_force": {"brute_force"},
                    "privilege": {"privilege_misuse", "privilege_escalation"},
                    "command_and_control": {"command_and_control"},
                }
                classifications = categories.get(attack_group)
                if classifications is None:
                    recognized = set().union(*categories.values())
                    entries = [entry for entry in entries if entry.classification not in recognized]
                else:
                    entries = [entry for entry in entries if entry.classification in classifications]
            open_count = sum(entry.analyst_status == "open" for entry in entries)
            queue_counts = {"open": open_count, "closed": len(entries) - open_count, "all": len(entries)}
            if analyst_status is not None:
                entries = [entry for entry in entries if entry.analyst_status == analyst_status]

        def sort_value(entry):
            if order in {"highest_risk", "lowest_risk"}:
                return entry.risk_assessment.score
            return entry.last_detected_at if group_by_incident else entry.observed_at

        def sort_identity(entry):
            return entry.incident_id if group_by_incident and entry.incident_id else entry.alert_id

        newest_first = order in {"recent", "highest_risk"}
        if group_by_incident or order != "recent":
            ranked = [entry for entry in entries if sort_value(entry) is not None]
            undated = [entry for entry in entries if sort_value(entry) is None]
            entries = sorted(ranked, key=lambda entry: (sort_value(entry), sort_identity(entry)), reverse=newest_first)
            entries.extend(sorted(undated, key=sort_identity, reverse=newest_first))
        try:
            page, next_cursor = paginate(
                entries,
                sort_key=sort_value,
                id_key=sort_identity,
                limit=limit,
                cursor=cursor,
                newest_first=newest_first,
            )
        except InvalidCursor as exc:
            raise HTTPException(
                status_code=400,
                detail=str(exc),
            ) from exc

        if queue_counts is not None:
            return AlertQueueResponse(
                total=len(entries), items=page, next_cursor=next_cursor, queue_counts=queue_counts,
            )
        return AlertListResponse(total=len(entries), items=with_alert_workflow(page), next_cursor=next_cursor)

    @app.get(
        "/api/v1/alerts/{alert_id}",
        response_model=AlertDetail,
    )
    def get_alert(
        alert_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> AlertDetail:
        require_approval_identity(authorization, request=request)

        return alert_detail(alert_id)

    def alert_detail(alert_id: str) -> AlertDetail:
        investigation = store.get(alert_id)
        alert_record = store.get_incident_alert(alert_id)

        if investigation is None:
            investigation = (
                investigation_for_incident(alert_record.incident_id)
                if alert_record is not None else None
            )
            if investigation is None:
                raise HTTPException(status_code=404, detail=f"Alert {alert_id} was not found.")
            investigation = investigation.model_copy(update={
                "alert_id": alert_id,
                "alert_metadata": alert_record.metadata,
                "normalized_event": alert_record.event_text,
                "source": alert_record.source,
                "status": "correlated",
            })

        entry = with_alert_workflow(build_alert_list(
            [
                (
                    investigation,
                    (
                        None
                        if alert_record is None
                        else alert_record.observed_at
                    ),
                )
            ]
        ))[0]

        return AlertDetail(
            **entry.model_dump(),
            normalized_event=investigation.normalized_event,
            event_text=(
                None
                if alert_record is None
                else alert_record.event_text
            ),
            ml_error=investigation.ml_error,
            misp_enrichment=investigation.misp_enrichment,
            misp_error=investigation.misp_error,
        )

    @app.get(
        "/api/v1/investigations",
        response_model=InvestigationListResponse,
    )
    def list_investigations(
        request: Request,
        status: str | None = None,
        incident_id: str | None = None,
        limit: int = Query(
            default=DEFAULT_LIST_LIMIT,
            ge=1,
            le=MAX_LIST_LIMIT,
        ),
        cursor: str | None = None,
        authorization: str | None = Header(default=None),
    ) -> InvestigationListResponse:
        require_approval_identity(authorization, request=request)

        entries = store.list_investigations(
            status=status,
            incident_id=incident_id,
        )

        try:
            page, next_cursor = paginate(
                entries,
                sort_key=lambda entry: entry.started_at,
                id_key=lambda entry: entry.investigation_id,
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(
                status_code=400,
                detail=str(exc),
            ) from exc

        return InvestigationListResponse(
            total=len(entries),
            items=page,
            next_cursor=next_cursor,
        )

    @app.get(
        (
            "/api/v1/investigations/"
            "{alert_id}"
        ),
        response_model=InvestigationResponse,
        dependencies=[Depends(authorize_legacy_investigation)],
    )
    def get_investigation(
        alert_id: str,
    ) -> InvestigationResponse:
        investigation = store.get(
            alert_id
        )

        if investigation is None:
            record = store.get_incident_investigation(
                alert_id
            )

            if record is not None:
                investigation = store.get(
                    record.primary_alert_id
                )
            else:
                related_alert = store.get_incident_alert(alert_id)
                if related_alert is not None:
                    investigation = investigation_for_incident(related_alert.incident_id)

        if investigation is None:
            raise HTTPException(
                status_code=404,
                detail=(
                    f"Investigation {alert_id} "
                    "was not found."
                ),
            )

        return investigation

    def investigation_for_incident(incident_id: str) -> InvestigationResponse | None:
        revisions = sorted(
            store.list_incident_investigations(incident_id),
            key=lambda record: (record.status == "complete", record.started_at, record.investigation_id),
            reverse=True,
        )
        for revision in revisions:
            investigation = store.get(revision.primary_alert_id)
            if investigation is not None and (
                investigation.incident_id == incident_id
                and investigation.investigation_id == revision.investigation_id
            ):
                return investigation
        return None

    @app.get(
        (
            "/api/v1/investigations/"
            "{alert_id}/case"
        ),
        response_model=CaseRecord,
        dependencies=[Depends(authorize_legacy_investigation)],
    )
    def get_case_for_investigation(
        alert_id: str,
    ) -> CaseRecord:
        case = store.get_case_by_alert_id(
            alert_id
        )

        if case is None:
            raise HTTPException(
                status_code=404,
                detail=(
                    f"Case for investigation "
                    f"{alert_id} was not found."
                ),
            )

        return case

    @app.get(
        (
            "/api/v1/investigations/"
            "{alert_id}/audit"
        ),
        response_model=list[AuditRecord],
        dependencies=[Depends(authorize_legacy_investigation)],
    )
    def get_investigation_audit_history(
        alert_id: str,
    ) -> list[AuditRecord]:
        return (
            configured_audit_store
            .list_by_alert_id(
                alert_id
            )
        )

    @app.get(
        "/api/v1/approvals",
        response_model=ApprovalListResponse,
    )
    def list_approvals(
        request: Request,
        status: str | None = None,
        incident_id: str | None = None,
        limit: int = Query(
            default=DEFAULT_LIST_LIMIT,
            ge=1,
            le=MAX_LIST_LIMIT,
        ),
        cursor: str | None = None,
        authorization: str | None = Header(default=None),
    ) -> ApprovalListResponse:
        require_approval_identity(authorization, request=request)

        entries = [
            approval
            for approval in (
                configured_incident_response_store
                .list_approval_requests(status=status)
            )
            if approval.archived_at is None
            and (incident_id is None or approval.incident_id == incident_id)
        ]

        try:
            page, next_cursor = paginate(
                entries,
                sort_key=lambda entry: entry.requested_at,
                id_key=lambda entry: entry.approval_id,
                limit=limit,
                cursor=cursor,
            )
        except InvalidCursor as exc:
            raise HTTPException(
                status_code=400,
                detail=str(exc),
            ) from exc

        return ApprovalListResponse(
            total=len(entries),
            items=page,
            next_cursor=next_cursor,
        )

    @app.get(
        "/api/v1/approvals/{approval_id}",
        response_model=(
            ApprovalRequestRecord
        ),
    )
    def get_approval_request(
        approval_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> ApprovalRequestRecord:
        require_approval_identity(authorization, request=request)
        approval = (
            configured_incident_response_store
            .get_approval_request(
                approval_id
            )
        )

        if approval is None:
            raise HTTPException(
                status_code=404,
                detail=(
                    "Approval request "
                    "was not found."
                ),
            )

        return approval

    @app.post(
        "/api/v1/investigations/{investigation_id}/commissioning-collection/{operation}",
        status_code=202,
    )
    @app.post(
        "/api/v1/investigations/{investigation_id}/enrolled-collection/{operation}",
        status_code=202,
    )
    def request_enrolled_collection(
        investigation_id: str,
        operation: Literal["get_asset_context", "capture_telemetry", "get_logs"],
        request: Request,
        request_id: UUID,
        x_athenasec_csrf: str | None = Header(default=None),
    ):
        from hashlib import sha256

        from app.schemas import ProposedActionRecord
        from app.services.cortex.enrolled_runtime import EnrolledJournalUnavailable
        from app.services.policy.action_policy_engine import evaluate_action_policy
        from app.services.risk.action_risk_engine import assess_action_risk

        principal = require_admin(request)
        if not x_athenasec_csrf or not secrets.compare_digest(x_athenasec_csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")
        if enrolled_runtime is None:
            raise HTTPException(status_code=409, detail="Enrolled Cortex collection is unavailable.")

        revision = store.get_incident_investigation(investigation_id)
        if revision is None:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        investigation = store.get(revision.primary_alert_id)
        if (investigation is None or investigation.investigation_id != investigation_id
                or investigation.incident_id != revision.incident_id or not investigation.original_wazuh_event):
            raise HTTPException(status_code=409, detail="The current investigation requires genuine Wazuh evidence.")
        origin = store.get_incident_alert(revision.primary_alert_id)
        asset = enrolled_runtime.asset(origin)
        if asset is None or not asset.manager_local or origin.incident_id != revision.incident_id:
            raise HTTPException(status_code=409, detail="The investigation is outside the enrolled Manager scope.")

        # The request ID is scoped to one investigation and operation. A retry
        # can read its retained state without retransmitting an uncertain action.
        scope = json.dumps([revision.incident_id, investigation_id, operation, str(request_id)])
        action_id = "PACT-collection-" + sha256(scope.encode()).hexdigest()
        response_store = configured_incident_response_store

        def retained_status():
            row = enrolled_runtime.state.read(action_id)
            status = enrolled_runtime.report_status(row, action_id=action_id, investigation_id=investigation_id)
            return {"proposed_action_id": action_id, **(status or {"status": "submission_unconfirmed"})}

        if response_store.get_proposed_action(action_id) is not None:
            return retained_status()
        if not effective_execution_enabled():
            raise HTTPException(status_code=409, detail="Current operator controls prohibit collection.")

        policy = action_policy_in_force()
        now = datetime.now(timezone.utc)
        action = ProposedActionRecord(
            proposed_action_id=action_id, incident_id=revision.incident_id,
            investigation_id=investigation_id, action_type=operation, target_type="endpoint",
            target=asset.asset_id, reversible=False, reason="Administrator requested read-only endpoint evidence.",
            proposed_at=now,
        )
        try:
            enrolled_runtime.bind_proposal(action, origin, policy)
        except EnrolledJournalUnavailable as exc:
            raise HTTPException(status_code=503, detail="The trusted journal source is temporarily unavailable.") from exc
        except (KeyError, ValueError, PermissionError) as exc:
            raise HTTPException(status_code=409, detail="A current trusted collection scope is unavailable.") from exc
        assessment = assess_action_risk(
            proposed_action=action, context=base_action_risk_context(action, {"alert": origin}), assessed_at=now,
        )
        decision = evaluate_action_policy(
            proposed_action=action, action_risk=assessment, decided_at=now, admin_policy=policy,
            incident_risk=investigation.risk_assessment.score,
        ).model_copy(update={"action_policy_version": policy.version})
        record_operator_event(
            principal, category="response", action="collect", target=action_id,
            event_type=(
                "enrolled_commissioning_collection_requested" if enrolled_runtime.commissioning
                else "enrolled_read_only_collection_requested"
            ),
            detail={"operation": operation, "investigation_id": investigation_id, "policy_outcome": decision.outcome},
        )
        response_store.save_proposed_action(action)
        response_store.save_action_risk(assessment)
        response_store.save_policy_decision(decision)
        if decision.outcome != "AUTO_ALLOWED":
            raise HTTPException(status_code=409, detail=decision.reason)
        run_structured_action_runtime(proposed_action=action, policy_decision=decision)
        return retained_status()

    @app.post("/api/v1/responses/enrolled/{proposed_action_id}/restore")
    def restore_enrolled_response(proposed_action_id: str, request: Request,
                                   x_athenasec_csrf: str | None = Header(default=None),
                                   reason: str | None = Body(None, embed=True, max_length=500)):
        principal = require_admin(request)
        if not x_athenasec_csrf or not secrets.compare_digest(x_athenasec_csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")
        action = configured_incident_response_store.get_proposed_action(proposed_action_id)
        if enrolled_runtime is None or action is None:
            raise HTTPException(status_code=404, detail="No matching enrolled response obligation.")
        record_operator_event(principal, category="response", action="restore", target=proposed_action_id,
                              event_type="authorized_enrolled_restoration_requested", detail={"reason": reason})
        try:
            enrolled_runtime.restore(action)
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail="Enrolled restoration could not be authorized.") from exc
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Restoration dispatch requires reconciliation.") from exc
        return enrolled_runtime.status(action)

    @app.post("/api/v1/responses/{response_action_id}/restore")
    def restore_response(
        response_action_id: str,
        request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
        reason: str | None = Body(None, embed=True, max_length=500),
    ):
        from uuid import uuid4
        from app.services.containment.containment_expiry_worker import process_due_containment_expiries

        principal = require_admin(request)
        if not x_athenasec_csrf or not secrets.compare_digest(x_athenasec_csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")
        expiry_store = configured_containment_expiry_store
        if expiry_store is None or configured_structured_action_verifier is None or configured_structured_rollback_executor is None:
            raise HTTPException(status_code=503, detail="Containment restoration is unavailable.")
        expiry_id = containment_expiry_id(response_action_id=response_action_id)
        existing = expiry_store.get_expiry(expiry_id)
        response = configured_incident_response_store.get_response_action(response_action_id)
        if (
            existing is None
            or response is None
            or existing.response_action_id != response_action_id
            or response.response_action_id != response_action_id
            or existing.proposed_action_id != response.proposed_action_id
            or existing.incident_id != response.incident_id
            or response.executor != "cortex"
            or response.status != "completed"
        ):
            raise HTTPException(status_code=404, detail="No verified containment obligation was found.")
        if existing.status == "COMPLETED":
            return existing
        if existing.status != "PENDING":
            raise HTTPException(status_code=409, detail="The obligation is already running or requires reconciliation.")

        def may_restore():
            return configured_autonomous_response_enabled and current_runtime_control().response_mode in {"AUTONOMOUS", "SUPERVISED"}

        if not may_restore():
            raise HTTPException(status_code=409, detail="Containment restoration is unavailable in the current response mode.")
        record_operator_event(
            principal, category="response", action="restore", target=response_action_id,
            event_type="authorized_manual_restoration_requested", detail={"expiry_id": expiry_id, "reason": reason},
        )
        completed = process_due_containment_expiries(
            expiry_store=expiry_store, response_store=configured_incident_response_store,
            audit_store=configured_audit_store, rollback_executor=configured_structured_rollback_executor,
            verifier=configured_structured_action_verifier, autonomous_response_enabled=True,
            can_execute_now=may_restore, target_coordinator=configured_target_coordinator,
            worker_id="manual-" + uuid4().hex, limit=1, manual_expiry_id=expiry_id,
        )
        result = completed[0] if completed else expiry_store.get_expiry(expiry_id)
        if result is not None and result.status == "COMPLETED":
            return result
        if result is not None and result.status == "FAILED":
            raise HTTPException(status_code=409, detail={
                "expiry_id": expiry_id,
                "status": result.status,
                "message": result.last_error,
            })
        raise HTTPException(status_code=409, detail="Restoration is in progress or requires reconciliation.")

    class ManagedResponseTarget(BaseModel):
        kind: Literal["native", "enrolled"]
        response_id: str = Field(min_length=1, max_length=128)

    class ManagedRestorationRequest(BaseModel):
        targets: list[ManagedResponseTarget] = Field(min_length=1, max_length=10)
        reason: str = Field(min_length=1, max_length=500)

    def managed_response_admin(request, csrf):
        principal = require_admin(request)
        if not csrf or not secrets.compare_digest(csrf, principal.csrf_token):
            raise HTTPException(status_code=403, detail="CSRF token required.")
        return principal

    def managed_response_inventory(request: Request, response: Response):
        from app.services.cortex.enrolled_action_verification import EXECUTION
        from app.services.cortex.enrolled_runtime import RESTORE, ROLE_BY_OPERATION

        require_admin(request)
        response.headers["Cache-Control"] = "no-store"
        cases = {}
        for case in configured_incident_response_store.list_all_incident_cases():
            cases.setdefault(case.incident_id, []).append(case.case_id)
        native_can_restore = (configured_autonomous_response_enabled and configured_structured_rollback_executor
                              and configured_structured_action_verifier
                              and current_runtime_control().response_mode in {"AUTONOMOUS", "SUPERVISED"})
        entries = [
            {"kind": "native", "response_id": run.response_action_id,
             "case_ids": cases.get(run.incident_id, []), **run.model_dump(mode="json"),
             "can_restore": bool(run.status == "completed" and run.expiry_status == "PENDING"
                                 and native_can_restore),
             "can_verify": bool(run.action_type == "block_ip" and run.target_type == "ip" and run.expiry_status == "PENDING"
                                and configured_structured_action_verifier
                                and hasattr(configured_containment_expiry_store, "record_endpoint_observation"))}
            for run in build_response_runs()
        ]
        if enrolled_runtime is not None:
            approvals = {}
            for approval in configured_incident_response_store.list_approval_requests(status="APPROVED"):
                approvals.setdefault((approval.proposed_action_id, approval.incident_id), approval.approval_id)
            for action_id, incident_id, phase, payload, updated_at in enrolled_runtime.state.list_runs():
                action = configured_incident_response_store.get_proposed_action(action_id)
                if action is None or action.incident_id != incident_id:
                    continue
                status = enrolled_runtime.report_status(
                    (phase, payload), action_id=action_id, investigation_id=action.investigation_id)
                if status is None:
                    continue
                origin = block_origin(action)
                identity = payload.get("identity") or {}
                # The persisted deadline is the watchdog observation deadline.
                duration = action.parameters.get("duration_minutes")
                duration = duration if type(duration) is int and duration > 0 else None
                execution = payload.get("execution")
                reported_at = execution.get("reported_at") if isinstance(execution, dict) else None
                estimated_expiry = (
                    reported_at + duration * 60 if duration and type(reported_at) is int
                    and 0 < reported_at < 4102444800 and phase in {"verified", "watchdog_observing"}
                    else None
                )
                approval_id = approvals.get((action_id, incident_id))
                asset = enrolled_runtime.asset(origin)
                restoration_operation = RESTORE.get(action.action_type)
                can_restore = False
                if (restoration_operation and asset and not enrolled_runtime.commissioning
                        and identity == enrolled_runtime.identity(action, asset)
                        and enrolled_runtime.status_from_row(action, (phase, payload))["can_restore"]):
                    roles = {ROLE_BY_OPERATION[restoration_operation], ROLE_BY_OPERATION[EXECUTION[restoration_operation][1]]}
                    can_restore = roles.issubset(asset.roles) and roles.issubset(enrolled_runtime.dispatch.configuration.responders)
                # Only project identifiers and lifecycle metadata. Receiver result
                # payloads can contain restricted credential handoff material.
                entries.append({
                    "kind": "enrolled", "response_id": action_id, "proposed_action_id": action_id,
                    "incident_id": incident_id, "investigation_id": action.investigation_id,
                    "alert_id": origin.alert_id if origin else None, "case_ids": cases.get(incident_id, []),
                    "action_type": action.action_type, "target": action.target,
                    "endpoint": identity.get("asset_id"), "created_at": action.proposed_at.isoformat(),
                    "updated_at": updated_at.isoformat(), "duration_minutes": duration,
                    "expires_at": datetime.fromtimestamp(estimated_expiry, timezone.utc).isoformat()
                    if estimated_expiry is not None else None,
                    "status": phase, "note": status["note"],
                    "enrolled_execution_job_id": status.get("initial_cortex_job_id"),
                    "enrolled_evidence_sha256": status.get("evidence_sha256"),
                    "policy_outcome": "APPROVAL_REQUIRED" if approval_id else (
                        "AUTO_ALLOWED" if action.action_type in {"capture_telemetry", "get_asset_context", "get_logs"} else None),
                    "approval_id": approval_id,
                    "restoration_method": payload.get("restoration_method") if phase == "restored"
                    and payload.get("restoration_method") in ("manual", "automatic") else None,
                    "can_restore": can_restore,
                })
        return {"items": entries}

    @app.post("/api/v1/responses/manage/bulk-restore")
    def restore_managed_responses(
        body: ManagedRestorationRequest, request: Request,
        x_athenasec_csrf: str | None = Header(default=None),
    ):
        principal = managed_response_admin(request, x_athenasec_csrf)
        reason = body.reason.strip()
        if not reason:
            raise HTTPException(status_code=422, detail="Enter a reason for restoration.")
        targets = {(item.kind, item.response_id): item for item in body.targets}
        if len(targets) != len(body.targets):
            raise HTTPException(status_code=422, detail="Select each response only once.")
        results = []
        for kind, response_id in targets:
            try:
                outcome = (
                    restore_response(response_id, request, x_athenasec_csrf, reason)
                    if kind == "native"
                    else restore_enrolled_response(response_id, request, x_athenasec_csrf, reason)
                )
                complete = kind == "native" or outcome.get("status") == "restored"
                result = {"status": "restored" if complete else "pending",
                          "message": "Restoration verified." if complete else "Independent verification is pending."}
            except HTTPException as error:
                detail = error.detail.get("message") if isinstance(error.detail, dict) else error.detail
                result = {"status": "unconfirmed" if error.status_code == 503 else "failed",
                          "message": detail or "Restoration requires review."}
            record_operator_event(principal, category="response", action="restore", target=response_id,
                                  event_type="managed_restoration_outcome", detail={"reason": reason, **result},
                                  result="Failed" if result["status"] in {"failed", "unconfirmed"} else "Success")
            results.append({"kind": kind, "response_id": response_id, **result})
        return {"items": results}

    active_response_verification_slot = BoundedSemaphore(1)

    @app.post("/api/v1/responses/manage/{response_action_id}/verify")
    def verify_managed_response(
        response_action_id: str, request: Request, x_athenasec_csrf: str | None = Header(default=None),
    ):
        from app.services.containment.containment_expiry_worker import _validate_original_containment
        from app.services.cortex.enforcement_binding import verify_bound_restoration

        principal = managed_response_admin(request, x_athenasec_csrf)
        expiry_store = configured_containment_expiry_store
        save_observation = getattr(expiry_store, "record_endpoint_observation", None)
        verifier = configured_structured_action_verifier
        if not save_observation or not verifier:
            raise HTTPException(status_code=503, detail="Native read-only observation is unavailable.")
        expiry_id = containment_expiry_id(response_action_id=response_action_id)
        initial = expiry_store.get_expiry(expiry_id)
        if initial is None or initial.response_action_id != response_action_id or initial.status != "PENDING":
            raise HTTPException(status_code=409, detail="No pending verified containment obligation.")
        if not active_response_verification_slot.acquire(blocking=False):
            raise HTTPException(status_code=429, detail="A firewall observation is already running.")
        try:
            coordinator = configured_target_coordinator
            try_hold = getattr(coordinator, "try_hold", None)
            with (try_hold(initial.target) if try_hold else coordinator.hold(initial.target)) as acquired:
                current = expiry_store.get_expiry(expiry_id)
                if acquired is False or current != initial:
                    raise HTTPException(status_code=409, detail="Containment changed or is busy. Refresh the response.")
                now = datetime.now(timezone.utc)
                if current.endpoint_observed_at and current.endpoint_observed_at > now - timedelta(minutes=1):
                    return {"state": current.endpoint_observed_state, "observed_at": current.endpoint_observed_at}
                try:
                    action, _, _ = _validate_original_containment(expiry=current, store=configured_incident_response_store)
                except ValueError as error:
                    raise HTTPException(status_code=409, detail="The original containment identity could not be verified.") from error
                has_unresolved_dispatch = getattr(configured_incident_response_store, "has_unresolved_cortex_dispatch", None)
                if (action.target_type != "ip" or action_binding_pin(action)
                        or (has_unresolved_dispatch and has_unresolved_dispatch(
                            target=current.target, response_action_id=response_action_id))
                        or expiry_store.has_other_unresolved_containment(
                            expiry_id=expiry_id, target=current.target, include_overlaps=True)):
                    raise HTTPException(status_code=409, detail="An unambiguous native IP obligation is required.")
                state, job = "unknown", None
                try:
                    observed = verify_bound_restoration(verifier, action)
                    details = observed.details
                    job = details.get("cortex_job_id")
                    if (details.get("target") == action.target and type(details.get("blocked")) is bool
                            and details.get("verification_source") == "cortex_read_only_responder"
                            and details.get("cortex_job_status") == "Success" and isinstance(job, str) and job):
                        if observed.status == "SUCCESS" and not details["blocked"]:
                            state = "absent"
                        elif observed.status == "FAILED" and details["blocked"]:
                            state = "present"
                except Exception as error:
                    logging.getLogger(__name__).warning("Active response observation failed: %s", type(error).__name__)
                now = datetime.now(timezone.utc)
                updated = current.model_copy(update={
                    "updated_at": now, "endpoint_observed_at": now, "endpoint_observed_state": state,
                    **({"status": "COMPLETED", "completed_at": now,
                        "external_verification_job_id": job} if state == "absent" else {}),
                })
                if not save_observation(current, updated):
                    raise HTTPException(status_code=409, detail="Expiry claimed the obligation during observation.")
                record_operator_event(principal, category="response", action="verify", target=response_action_id,
                                      event_type="managed_endpoint_observed",
                                      detail={"state": state, "verification_job_id": job if state != "unknown" else None})
                return {"state": state, "observed_at": now}
        finally:
            active_response_verification_slot.release()

    @app.get(
        "/api/v1/approvals/{approval_id}/action",
        response_model=ApprovalActionDetail,
    )
    def get_approval_action(approval_id: str, request: Request,
                            authorization: str | None = Header(default=None)):
        # The approval record holds only ids; approvers need the action itself.
        require_approval_identity(authorization, request=request)
        store = configured_incident_response_store
        approval = store.get_approval_request(approval_id)
        if approval is None:
            raise HTTPException(status_code=404, detail="Approval request was not found.")
        return ApprovalActionDetail(
            approval=approval,
            proposed_action=store.get_proposed_action(approval.proposed_action_id),
            policy_decision=store.get_policy_decision(approval.policy_decision_id),
        )

    @app.post(
        (
            "/api/v1/approvals/"
            "{approval_id}/decision"
        ),
        response_model=(
            ApprovalRequestRecord
        ),
    )
    def decide_approval(
        approval_id: str,
        request: ApprovalDecisionRequest,
        http_request: Request,
        authorization: str | None = Header(default=None),
        x_athenasec_csrf: str | None = Header(default=None),
    ) -> ApprovalRequestRecord:
        principal = require_approval_identity(
            authorization, allow_decision=True,
            request=http_request, csrf=x_athenasec_csrf,
        )
        if request.decision == "APPROVED":
            pending = configured_incident_response_store.get_approval_request(approval_id)
            if pending is not None:
                bound = configured_incident_response_store.get_policy_decision(pending.policy_decision_id)
                action = configured_incident_response_store.get_proposed_action(pending.proposed_action_id)
                current = action_policy_view(lambda: current_or_default(configured_action_policy_store))
                if bound is not None and (bound.action_policy_version or 0) != current.version:
                    raise HTTPException(status_code=409, detail="The action policy changed. A new approval is required.")
                if action is not None:
                    if action.action_type == "lock_account" and getattr(principal, "role", None) != "Administrator":
                        raise HTTPException(status_code=403, detail="An administrator must approve account locking.")
                    if action.action_type == "block_ip" and action.target_type == "network" and (
                        getattr(principal, "role", None) != "Administrator"
                    ):
                        raise HTTPException(status_code=403, detail="An administrator must approve range containment.")
                    origin = block_origin(action) if action.action_type == "block_ip" else None
                    scope_denial = scoped_block_denial(action, current, origin)
                    if scope_denial:
                        raise HTTPException(status_code=409, detail=scope_denial)
                if action is not None and bound is not None and bound.action_policy_version is not None:
                    key = AGENT_ACTION_KEYS.get(action.action_type, action.action_type)
                    rule = whitelist_entry(current, key)
                    if rule and rule.limits and rule.limits.approver == "soc_lead":
                        if getattr(principal, "role", None) != "Administrator":
                            raise HTTPException(status_code=403, detail="An administrator must approve this action.")
        try:
            resolution = (
                resolve_approval_request(
                    store=(
                        configured_incident_response_store
                    ),
                    approval_id=(
                        approval_id
                    ),
                    decision=(
                        request.decision
                    ),
                    decided_by=(
                        principal.operator_id
                    ),
                    reason=request.reason,
                )
            )

        except LookupError as exc:
            raise HTTPException(
                status_code=404,
                detail=str(exc),
            ) from exc

        except ValueError as exc:
            raise HTTPException(
                status_code=409,
                detail=str(exc),
            ) from exc

        approval = (
            resolution.approval
        )

        save_incident_audit_event(
            incident_id=(
                approval.incident_id
            ),
            event_type=(
                "approval_decided"
            ),
            entity_type=(
                "approval_request"
            ),
            entity_id=(
                approval.approval_id
            ),
            message=(
                "Human approval decision "
                "was recorded."
            ),
            details={
                "proposed_action_id": (
                    approval
                    .proposed_action_id
                ),
                "status": (
                    approval.status
                ),
                "decided_by": (
                    approval.decided_by
                ),
                "decision_reason": (
                    approval
                    .decision_reason
                ),
            },
        )

        if (
            resolution.incident_case
            is not None
        ):
            case = (
                resolution.incident_case
            )

            save_incident_audit_event(
                incident_id=(
                    case.incident_id
                ),
                event_type=(
                    "case_created"
                ),
                entity_type="case",
                entity_id=(
                    case.case_id
                ),
                message=(
                    "AthenaSec created "
                    "an incident case "
                    "after the approval "
                    "workflow did not "
                    "authorize execution."
                ),
                details={
                    "policy_decision_id": (
                        case
                        .policy_decision_id
                    ),
                    "reason": (
                        case.reason
                    ),
                },
            )

        if approval.status == "APPROVED":
            proposed_action = (
                configured_incident_response_store
                .get_proposed_action(
                    approval
                    .proposed_action_id
                )
            )

            policy_decision = (
                configured_incident_response_store
                .get_policy_decision(
                    approval
                    .policy_decision_id
                )
            )

            if (
                proposed_action is None
                or policy_decision is None
            ):
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "Approved action "
                        "references missing "
                        "runtime records."
                    ),
                )

            run_structured_action_runtime(
                proposed_action=(
                    proposed_action
                ),
                policy_decision=(
                    policy_decision
                ),
                approval_id=(
                    approval.approval_id
                ),
            )

        return approval

    from app.services.athena import register_athena

    register_athena(app, require_web_session, require_self, SESSION_COOKIE_NAME,
                    getattr(configured_browser_auth_store, "database_url", None))
    return app
