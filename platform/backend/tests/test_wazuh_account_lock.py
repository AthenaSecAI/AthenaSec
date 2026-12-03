import base64
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from app.graph.graph import build_investigation_graph
from app.main import create_app
from app.schemas import (
    ActionPolicyContent,
    ActionPolicyLimits,
    ActionWhitelistEntry,
    IncidentAlertRecord,
    IncidentPolicyDecisionRecord,
    ResponseActionProposal,
    ResponseActionRecord,
    StructuredResponseProposal,
)
from app.services.audit.audit_store import InMemoryAuditStore
from app.services.auth.operator_identity import InMemoryOperatorIdentityStore
from app.services.containment.containment_expiry_store import InMemoryContainmentExpiryStore
from app.services.containment.containment_expiry_worker import process_due_containment_expiries
from app.services.investigations.investigation_store import InMemoryInvestigationStore
from app.services.policy.action_catalogue import default_action_policy, validate_action_policy
from app.services.policy.action_policy_engine import evaluate_action_policy
from app.services.response import wazuh_account_lock as lock
from app.services.response.structured_response_runtime import process_structured_response_action
from app.services.risk.action_risk_engine import _action_risk_id
from app.services.storage.incident_response_store import InMemoryIncidentResponseStore
from tests.test_action_policy_engine import DECIDED_AT, make_action, make_action_risk
from tests.test_structured_runtime_api import (
    FakeClassifier,
    FakeEvidenceProvider,
    FakeExecutor,
    FakeRollback,
    FakeVerifier,
    make_analysis,
    submit,
)

KEY = b"k" * 40
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


# ---- policy ------------------------------------------------------------------

def lock_policy(mode="automatic", max_minutes=60) -> ActionPolicyContent:
    policy = default_action_policy()
    policy.whitelist.append(ActionWhitelistEntry(
        action="lock_account", mode=mode,
        limits=ActionPolicyLimits(max_minutes=max_minutes, approver="soc_lead",
                                  window_minutes=15, min_risk=65),
    ))
    return policy


def lock_decision(*, target="alice", duration=30, risk=85, privileged=False, alerts=1,
                  classification="privilege_misuse", admin="auto"):
    action_risk = make_action_risk(score=60, requires_approval=True).model_copy(
        update={"privileged_target": privileged}
    )
    return evaluate_action_policy(
        proposed_action=make_action(action_type="lock_account", target_type="account",
                                    target=target, duration_minutes=duration),
        action_risk=action_risk,
        decided_at=DECIDED_AT,
        admin_policy=lock_policy() if admin == "auto" else admin,
        incident_risk=risk,
        incident_classification=classification,
        incident_alert_count=alerts,
    )


@pytest.fixture
def flag_on(monkeypatch):
    monkeypatch.setenv("ATHENASEC_AUTO_ACCOUNT_LOCK_ENABLED", "true")
    monkeypatch.delenv("ATHENASEC_ACCOUNT_LOCK_NEVER", raising=False)


def test_flag_off_keeps_account_locks_on_human_approval(monkeypatch):
    monkeypatch.delenv("ATHENASEC_AUTO_ACCOUNT_LOCK_ENABLED", raising=False)

    decision = lock_decision(risk=100)
    root = lock_decision(target="root")

    assert (decision.outcome, decision.policy_id) == ("APPROVAL_REQUIRED", "POL-ACTION-HUMAN-APPROVAL")
    assert root.outcome == "APPROVAL_REQUIRED"


def test_normal_account_is_locked_automatically_within_limits(flag_on):
    decision = lock_decision(risk=80, duration=60)

    assert (decision.outcome, decision.policy_id) == ("AUTO_ALLOWED", "POL-ACCOUNT-LOCK-AUTO")
    assert lock_decision(risk=79).outcome == "APPROVAL_REQUIRED"
    assert lock_decision(duration=None).outcome == "APPROVAL_REQUIRED"


def test_admin_account_needs_higher_risk_two_alerts_and_shorter_lock(flag_on):
    assert lock_decision(privileged=True, risk=90, duration=30, alerts=2).outcome == "AUTO_ALLOWED"
    assert lock_decision(privileged=True, risk=89, duration=30, alerts=2).outcome == "APPROVAL_REQUIRED"
    assert lock_decision(privileged=True, risk=95, duration=31, alerts=2).outcome == "APPROVAL_REQUIRED"
    assert lock_decision(privileged=True, risk=95, duration=30, alerts=1).outcome == "APPROVAL_REQUIRED"
    assert lock_decision(privileged=True, risk=95, duration=30, alerts=None).outcome == "APPROVAL_REQUIRED"


def test_root_and_never_list_are_denied_outright(flag_on, monkeypatch):
    monkeypatch.setenv("ATHENASEC_ACCOUNT_LOCK_NEVER", "svc-backup, Breakglass")

    for target in ("root", "svc-backup", "breakglass"):
        decision = lock_decision(target=target, admin=lock_policy(mode="approval"))
        assert (decision.outcome, decision.policy_id) == ("NOT_ALLOWED", "POL-ACCOUNT-LOCK-NEVER")


def test_other_classifications_and_approval_mode_fall_back_to_approval(flag_on):
    assert lock_decision(classification="brute_force").outcome == "APPROVAL_REQUIRED"
    assert lock_decision(classification=None).outcome == "APPROVAL_REQUIRED"
    assert lock_decision(admin=lock_policy(mode="approval")).outcome == "APPROVAL_REQUIRED"
    assert lock_decision(admin=None).outcome == "APPROVAL_REQUIRED"


def test_admin_whitelist_still_governs_account_locks(flag_on):
    unlisted = lock_decision(admin=default_action_policy())

    assert (unlisted.outcome, unlisted.policy_id) == ("NOT_ALLOWED", "POL-ADMIN-NOT-WHITELISTED")
    assert lock_decision(admin=lock_policy(max_minutes=20), duration=30).policy_id == "POL-ADMIN-LIMIT"


def test_only_lock_account_may_join_block_ip_as_automatic_tier2():
    assert validate_action_policy(lock_policy()) == []
    assert "lock_account may last at most 60 minutes." in validate_action_policy(lock_policy(max_minutes=61))

    isolate = default_action_policy()
    isolate.whitelist[-1] = isolate.whitelist[-1].model_copy(update={"mode": "automatic"})
    assert "isolate_host always needs a person's approval; it cannot be automatic." in (
        validate_action_policy(isolate)
    )


def test_privileged_target_survives_the_response_store():
    store = InMemoryIncidentResponseStore()
    record = make_action_risk().model_copy(update={"privileged_target": True})

    store.save_action_risk(record)

    assert store.get_action_risk(record.action_risk_id).privileged_target is True


# ---- signing, agent resolution, rate limits ---------------------------------

class FakeWazuhApi:
    def __init__(self):
        self.calls = []

    def run_active_response(self, agent_id, argument):
        self.calls.append((agent_id, argument))
        return {"error": 0, "data": {"total_affected_items": 1}}


def lock_action(target="alice", duration=30, pid="PACT-LOCK-1", incident="INC-1"):
    return make_action(action_type="lock_account", target_type="account", target=target,
                       duration_minutes=duration).model_copy(
        update={"proposed_action_id": pid, "incident_id": incident})


def stores(*, agents=("001",), privileged=False, action=None):
    response = InMemoryIncidentResponseStore()
    alerts = InMemoryInvestigationStore()
    action = action or lock_action()
    for index, agent in enumerate(agents):
        alerts.save_incident_alert(IncidentAlertRecord(
            incident_id=action.incident_id, alert_id=f"{action.incident_id}-A{index}",
            source="wazuh", event_text="sudo", observed_at=NOW,
            metadata={} if agent is None else {"agent_id": agent},
        ))
    response.save_proposed_action(action)
    response.save_action_risk(make_action_risk(proposed_action_id=action.proposed_action_id).model_copy(
        update={"action_risk_id": _action_risk_id(action.proposed_action_id),
                "privileged_target": privileged}))
    return response, alerts


def executor(response, alerts, api=None, fleet=3):
    return lock.WazuhAccountLockExecutor(
        client=api or FakeWazuhApi(), key_file="/unused", response_store=response,
        alert_store=alerts, clock=lambda: NOW, fleet_max_per_hour=fleet,
    )


@pytest.fixture(autouse=True)
def fixed_key(monkeypatch):
    monkeypatch.setattr(lock, "read_endpoint_signing_key", lambda path: KEY)


def test_envelope_matches_the_contract_byte_for_byte():
    response, alerts = stores(privileged=True)
    api = FakeWazuhApi()

    result = executor(response, alerts, api).execute(lock_action())

    agent_id, argument = api.calls[0]
    envelope = json.loads(base64.urlsafe_b64decode(argument))
    document = envelope["document"]
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    expected_envelope = json.dumps(
        {"document": document, "signature": hmac.new(KEY, canonical, hashlib.sha256).hexdigest()},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode()

    assert agent_id == "001"
    assert base64.urlsafe_b64decode(argument) == expected_envelope
    assert argument == base64.urlsafe_b64encode(expected_envelope).decode("ascii")
    assert set(document) == {"version", "action_id", "op", "agent_id", "account", "duration_minutes",
                             "privileged", "issued_at", "expires_at", "nonce"}
    assert document["version"] == 1 and document["op"] == "lock"
    assert document["action_id"] == "PACT-LOCK-1" and document["account"] == "alice"
    assert document["duration_minutes"] == 30 and document["privileged"] is True
    assert document["issued_at"] == int(NOW.timestamp())
    assert document["expires_at"] == document["issued_at"] + 120
    assert len(document["nonce"]) == 32 and int(document["nonce"], 16) >= 0
    assert result.details["agent_id"] == "001"


def test_wazuh_api_client_authenticates_and_requires_one_affected_agent():
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.path == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "T0K"}, "error": 0})
        return httpx.Response(200, json={"error": 0, "data": {"total_affected_items": affected}})

    client = lock.WazuhApiClient(base_url="https://wazuh:55000", user="u", password="p",
                                 transport=httpx.MockTransport(handler))
    affected = 1
    client.run_active_response("001", "ENV")

    put = seen[1]
    assert seen[0].headers["Authorization"].startswith("Basic ")
    assert put.method == "PUT" and put.url.params["agents_list"] == "001"
    assert put.headers["Authorization"] == "Bearer T0K"
    assert json.loads(put.content) == {"command": "!athenasec-account-lock.py", "arguments": ["ENV"]}

    affected = 0
    with pytest.raises(RuntimeError):
        client.run_active_response("001", "ENV")
    with pytest.raises(ValueError):
        lock.WazuhApiClient(base_url="http://wazuh:55000", user="u", password="p")


@pytest.mark.parametrize("agents", [(), ("001", "002"), ("001", None), ("000",), ("12",), ("abc",)])
def test_agent_resolution_fails_closed(agents):
    response, alerts = stores(agents=agents)
    api = FakeWazuhApi()

    with pytest.raises(PermissionError):
        executor(response, alerts, api).execute(lock_action())

    assert api.calls == []


def record_prior_lock(response, alerts, pid, *, agent="001", privileged=False, minutes_ago=10,
                      status="completed"):
    action = lock_action(pid=pid, incident="INC-" + pid)
    stores(agents=(agent,), privileged=privileged, action=action)
    response.save_proposed_action(action)
    response.save_action_risk(make_action_risk(proposed_action_id=pid).model_copy(
        update={"action_risk_id": _action_risk_id(pid), "privileged_target": privileged}))
    record = ResponseActionRecord(
        response_action_id="ACT-" + pid, incident_id=action.incident_id, proposed_action_id=pid,
        executor="wazuh", status=status, created_at=NOW - timedelta(minutes=minutes_ago),
    )
    response.save_response_action(record)
    from app.schemas import ActionExecutionResultRecord
    from app.services.execution.structured_execution import _action_result_id
    response.save_action_result(ActionExecutionResultRecord(
        action_result_id=_action_result_id(record.response_action_id),
        response_action_id=record.response_action_id, status="completed", message="ok",
        details={"agent_id": agent}, recorded_at=record.created_at,
    ))


def test_fleet_limit_counts_recent_lock_executions():
    response, alerts = stores()
    for index in range(2):
        record_prior_lock(response, alerts, f"P{index}", agent="00" + str(index + 2))
    record_prior_lock(response, alerts, "OLD", minutes_ago=61)
    record_prior_lock(response, alerts, "BLOCKED", status="blocked")
    api = FakeWazuhApi()

    executor(response, alerts, api, fleet=3).execute(lock_action())
    assert len(api.calls) == 1

    with pytest.raises(PermissionError, match="fleet-wide"):
        executor(response, alerts, api, fleet=2).execute(lock_action())
    assert len(api.calls) == 1


def test_one_privileged_lock_per_agent_per_hour():
    response, alerts = stores(privileged=True)
    record_prior_lock(response, alerts, "OTHER-AGENT", agent="002", privileged=True)
    record_prior_lock(response, alerts, "UNPRIVILEGED", agent="001", privileged=False)
    api = FakeWazuhApi()

    executor(response, alerts, api).execute(lock_action())
    assert len(api.calls) == 1

    record_prior_lock(response, alerts, "SAME-AGENT", agent="001", privileged=True)
    with pytest.raises(PermissionError, match="privileged"):
        executor(response, alerts, api, fleet=10).execute(lock_action())
    assert len(api.calls) == 1


# ---- verification ------------------------------------------------------------

class FakeIndexer:
    def __init__(self, *results):
        self.results = list(results)
        self.queries = []

    def search_alerts(self, query):
        self.queries.append(query)
        return [{"_source": {"data": {"athenasec_account_lock": result}}} for result in self.results]


def host_result(status, op="lock", **changes):
    return {"action_id": "PACT-LOCK-1", "op": op, "agent_id": "001", "account": "alice",
            "status": status, "locked": status == "LOCKED", "reason": changes.pop("reason", ""),
            **changes}


def verifier(indexer):
    ticks = iter(range(0, 1000, 10))
    return lock.WazuhAccountLockVerifier(search_client=indexer, timeout_seconds=60,
                                         sleep=lambda _: None, monotonic=lambda: next(ticks))


def action_result(agent="001"):
    from app.schemas import ActionExecutionResultRecord
    return ActionExecutionResultRecord(action_result_id="ARES-1", response_action_id="ACT-1",
                                       status="completed", message="sent",
                                       details={"agent_id": agent}, recorded_at=NOW)


def test_verifier_maps_host_results_to_statuses():
    locked = FakeIndexer(host_result("LOCKED"))

    assert verifier(locked).verify(lock_action(), action_result()).status == "SUCCESS"
    must = locked.queries[0]["query"]["bool"]["must"]
    assert {"term": {"data.athenasec_account_lock.action_id": "PACT-LOCK-1"}} in must
    assert {"term": {"data.athenasec_account_lock.op": "lock"}} in must

    refused = verifier(FakeIndexer(host_result("REFUSED", reason="account is root"))).verify(
        lock_action(), action_result())
    assert refused.status == "FAILED" and "account is root" in refused.message
    assert verifier(FakeIndexer(host_result("FAILED"))).verify(lock_action(), action_result()).status == "FAILED"
    assert verifier(FakeIndexer(host_result("LOCKED"))).verify(
        lock_action(), action_result(agent="002")).status == "FAILED"

    nothing = FakeIndexer()
    assert verifier(nothing).verify(lock_action(), action_result()).status == "UNVERIFIED"
    assert len(nothing.queries) == 6
    assert verifier(FakeIndexer(host_result("LOCKED", account="bob"))).verify(
        lock_action(), action_result()).status == "UNVERIFIED"


def test_release_check_requires_unlocked():
    released = verifier(FakeIndexer(host_result("UNLOCKED", op="unlock"))).verify_released(lock_action())

    assert released.status == "SUCCESS" and released.details["locked"] is False
    assert verifier(FakeIndexer(host_result("FAILED", op="unlock"))).verify_released(
        lock_action()).status == "FAILED"
    assert verifier(FakeIndexer()).verify_released(lock_action()).status == "UNVERIFIED"


# ---- runtime and automatic unlock -------------------------------------------

class ScriptedIndexer:
    def __init__(self):
        self.results = []

    def search_alerts(self, query):
        op = query["query"]["bool"]["must"][1]["term"]["data.athenasec_account_lock.op"]
        return [{"_source": {"data": {"athenasec_account_lock": result}}}
                for result in self.results if result["op"] == op]


def test_lock_account_runs_through_runtime_and_expiry_unlocks_it():
    response, alerts = stores()
    api = FakeWazuhApi()
    indexer = ScriptedIndexer()
    indexer.results.append(host_result("LOCKED"))
    sender = {"client": api, "key_file": "/unused", "response_store": response, "clock": lambda: NOW}
    runtime = lock.WazuhAccountLockRuntime(
        executor=lock.WazuhAccountLockExecutor(alert_store=alerts, **sender),
        verifier=verifier(indexer),
        rollback_executor=lock.WazuhAccountUnlockExecutor(**sender),
    )
    action = lock_action()
    decision = IncidentPolicyDecisionRecord(
        decision_id="PDEC-1", incident_id=action.incident_id,
        proposed_action_id=action.proposed_action_id, policy_id="POL-ACCOUNT-LOCK-AUTO",
        outcome="AUTO_ALLOWED", reason="auto", decided_at=NOW,
    )
    expiries = InMemoryContainmentExpiryStore()

    outcome = process_structured_response_action(
        store=response, proposed_action=action, policy_decision=decision,
        executor=runtime.executor, verifier=runtime.verifier,
        rollback_executor=runtime.rollback_executor, autonomous_response_enabled=True,
        containment_expiry_store=expiries, now=NOW,
    )

    assert outcome.outcome == "verified"
    assert outcome.execution.response_action.executor == "wazuh"
    assert outcome.expiry.target == "alice" and outcome.expiry.rollback_action_type == "unlock_account"
    assert len(api.calls) == 1

    indexer.results.append(host_result("UNLOCKED", op="unlock"))
    finished = process_due_containment_expiries(
        expiry_store=expiries, response_store=response, audit_store=InMemoryAuditStore(),
        rollback_executor=None, verifier=None, worker_id="w", autonomous_response_enabled=True,
        clock=lambda: NOW + timedelta(minutes=31), runtimes={"lock_account": runtime},
    )

    assert [record.status for record in finished] == ["COMPLETED"]
    unlock = json.loads(base64.urlsafe_b64decode(api.calls[1][1]))["document"]
    assert (api.calls[1][0], unlock["op"], unlock["duration_minutes"]) == ("001", "unlock", 0)


def test_expiry_fails_when_unlock_is_not_confirmed():
    response, alerts = stores()
    api = FakeWazuhApi()
    indexer = ScriptedIndexer()
    indexer.results.append(host_result("LOCKED"))
    sender = {"client": api, "key_file": "/unused", "response_store": response, "clock": lambda: NOW}
    runtime = lock.WazuhAccountLockRuntime(
        executor=lock.WazuhAccountLockExecutor(alert_store=alerts, **sender),
        verifier=verifier(indexer),
        rollback_executor=lock.WazuhAccountUnlockExecutor(**sender),
    )
    action = lock_action()
    decision = IncidentPolicyDecisionRecord(
        decision_id="PDEC-1", incident_id=action.incident_id,
        proposed_action_id=action.proposed_action_id, policy_id="POL-ACCOUNT-LOCK-AUTO",
        outcome="AUTO_ALLOWED", reason="auto", decided_at=NOW,
    )
    expiries = InMemoryContainmentExpiryStore()
    process_structured_response_action(
        store=response, proposed_action=action, policy_decision=decision,
        executor=runtime.executor, verifier=runtime.verifier,
        rollback_executor=runtime.rollback_executor, autonomous_response_enabled=True,
        containment_expiry_store=expiries, now=NOW,
    )

    finished = process_due_containment_expiries(
        expiry_store=expiries, response_store=response, audit_store=InMemoryAuditStore(),
        rollback_executor=None, verifier=None, worker_id="w", autonomous_response_enabled=True,
        clock=lambda: NOW + timedelta(minutes=31), runtimes={"lock_account": runtime},
    )

    assert [record.status for record in finished] == ["FAILED"]


# ---- routing -----------------------------------------------------------------

def test_lock_account_routes_to_the_wazuh_runtime_and_block_ip_to_cortex(monkeypatch):
    monkeypatch.delenv("ATHENASEC_AUTO_ACCOUNT_LOCK_ENABLED", raising=False)
    proposal = StructuredResponseProposal(summary="Contain.", actions=[
        ResponseActionProposal(action_type="block_ip", target_type="ip", target="203.0.113.10",
                               duration_minutes=480, reason="Contain source.", evidence_refs=["E001"]),
        ResponseActionProposal(action_type="lock_account", target_type="account", target="root",
                               duration_minutes=30, reason="Contain account.", evidence_refs=["E001"]),
    ])
    graph = build_investigation_graph(
        evidence_provider=FakeEvidenceProvider(),
        analyzer=lambda context: make_analysis(),
        response_proposer=lambda context: proposal,
        action_policy_clock=lambda: datetime.now(timezone.utc),
    )
    identity = InMemoryOperatorIdentityStore()
    token = identity.provision(operator_id="analyst-001", can_approve=True)
    cortex, wazuh = FakeExecutor(), FakeExecutor()
    account_lock = lock.WazuhAccountLockRuntime(
        executor=wazuh, verifier=FakeVerifier(), rollback_executor=FakeRollback())
    app = create_app(
        investigation_graph=graph, investigation_store=InMemoryInvestigationStore(),
        audit_store=InMemoryAuditStore(), incident_response_store=InMemoryIncidentResponseStore(),
        ml_classifier=FakeClassifier(), wazuh_ingest_key="m6-key", autonomous_response_enabled=True,
        response_mode="SUPERVISED", operator_control_key="operator-key",
        operator_identity_store=identity, structured_action_executor=cortex,
        structured_action_verifier=FakeVerifier(), structured_rollback_executor=FakeRollback(),
        account_lock_runtime=account_lock,
    )
    client = TestClient(app)
    client.headers["Authorization"] = "Bearer " + token

    body = submit(client).json()
    approvals = {request["proposed_action_id"]: request["approval_id"]
                 for request in body["approval_requests"]}
    actions = {action["action_type"]: action["proposed_action_id"] for action in body["proposed_actions"]}

    for action_type in ("lock_account", "block_ip"):
        decided = client.post(
            f"/api/v1/approvals/{approvals[actions[action_type]]}/decision",
            headers={"X-AthenaSec-Operator-Key": "operator-key"},
            json={"decision": "APPROVED", "decided_by": "analyst-001", "reason": "Approved."},
        )
        assert decided.status_code == 200

    assert [action.action_type for action in wazuh.calls] == ["lock_account"]
    assert [action.action_type for action in cortex.calls] == ["block_ip"]


def test_partial_wazuh_configuration_stops_startup(monkeypatch):
    for name in ("WAZUH_API_USER", "WAZUH_API_PASSWORD", "ATHENASEC_ACCOUNT_LOCK_SIGNING_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("WAZUH_API_URL", raising=False)
    assert lock.build_wazuh_account_lock_runtime_from_env(response_store=None, alert_store=None) is None

    monkeypatch.setenv("WAZUH_API_URL", "https://wazuh:55000")
    with pytest.raises(RuntimeError, match="WAZUH_API_USER"):
        lock.build_wazuh_account_lock_runtime_from_env(response_store=None, alert_store=None)
