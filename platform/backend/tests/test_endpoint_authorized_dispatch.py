"""Tests for authorization, journal ordering, fail-closed transport receipt.

No live Cortex, signing key, Wazuh or endpoint side effects.
"""
import os
import sys
import importlib.util
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock
import pytest

# Load in isolation to exercise orchestration without a complete app tree.
TARGET = Path(__file__).resolve().parents[1] / "app/services/cortex/endpoint_authorized_dispatch.py"

@pytest.fixture
def module(monkeypatch):
    fake = ModuleType("app.services.cortex.endpoint_authorization")
    fake.issue_endpoint_authorization = Mock(return_value={
        "action_id": "PACT-001", "agent_id": "001", "authorization": {"signature": "mock"}
    })
    monkeypatch.setitem(sys.modules, "app.services.cortex.endpoint_authorization", fake)
    name = "_athenasec_test_endpoint_dispatch"
    spec = importlib.util.spec_from_file_location(name, TARGET)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, mod)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "read_endpoint_signing_key", lambda _: b"x" * 32)
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "true")
    return mod

class Journal:
    def __init__(self):
        self.events=[]
        self.reservable=True
    def reserve(self, **data):
        self.events.append(("reserve", data))
        return self.reservable
    def record(self, **data):
        self.events.append(("record", data))

class Transport:
    def __init__(self, journal):
        self.journal=journal
        self.calls=0
        self.result={"status":"DISPATCHED_UNVERIFIED", "action_id":"PACT-001", "agent_id":"001", "cortex_job_id":"cortex-job-1"}
    def dispatch_pre_authorized(self, *, document):
        assert self.journal.events[0][0] == "reserve"
        self.calls+=1
        return self.result

@pytest.fixture
def setup(module):
    j=Journal(); t=Transport(j)
    svc=module.AuthorizedEndpointDispatch(transport=t, journal=j, key_file="/protected/key")
    opts=dict(store=object(), proposed_action_id="PACT-001", policy_decision_id="PDEC-001",
              agent_id="001", approval_id=None, response_mode="SUPERVISED",
              execution_enabled=True, target_protection_check=lambda **kw: False)
    return module,svc,j,t,opts

def test_only_pending_unverified_is_returned(setup):
    mod,svc,j,t,opts=setup
    result=svc.submit(**opts)
    assert result.status == "DISPATCHED_UNVERIFIED"
    assert not hasattr(result,"verified")
    assert [e[0] for e in j.events] == ["reserve", "record"]
    assert j.events[-1][1]["status"] == "DISPATCHED_UNVERIFIED"

def test_kill_switch_prevents_issuing_and_dispatch(setup,monkeypatch):
    mod,svc,j,t,opts=setup
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "false")
    with pytest.raises(PermissionError): svc.submit(**opts)
    assert not j.events and t.calls==0

def test_no_target_protection_fails_closed(setup):
    mod,svc,j,t,opts=setup
    opts["target_protection_check"] = None
    with pytest.raises(PermissionError): svc.submit(**opts)
    assert t.calls==0

def test_shadow_mode_fails_closed(setup):
    mod,svc,j,t,opts=setup
    opts["response_mode"] = "SHADOW"
    with pytest.raises(PermissionError): svc.submit(**opts)
    assert t.calls==0

def test_journal_reservation_failure_prevents_dispatch(setup):
    mod,svc,j,t,opts=setup
    j.reservable=False
    with pytest.raises(PermissionError): svc.submit(**opts)
    assert t.calls==0

def test_transport_failure_is_not_silently_completed(setup):
    mod,svc,j,t,opts=setup
    t.result["status"]="Success"
    with pytest.raises(RuntimeError): svc.submit(**opts)
    assert j.events[-1][1]["status"] == "DISPATCH_UNKNOWN_REQUIRES_RECONCILIATION"

def test_mismatched_transport_identity_rejected(setup):
    mod,svc,j,t,opts=setup
    t.result["agent_id"]="002"
    with pytest.raises(RuntimeError): svc.submit(**opts)

def test_journal_dependency_is_mandatory(module):
    with pytest.raises(ValueError): module.AuthorizedEndpointDispatch(
        transport=object(), journal=object(), key_file="/protected/key")
