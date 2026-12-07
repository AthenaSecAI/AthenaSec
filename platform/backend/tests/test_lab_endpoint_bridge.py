from types import SimpleNamespace
import pytest
from app.services.response.lab_endpoint_bridge import dispatch_lab_endpoint_action


def test_kill_switch_blocks_without_loading_credentials(monkeypatch):
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "false")
    action = SimpleNamespace(action_type="kill_process")
    decision = SimpleNamespace(outcome="AUTO_ALLOWED")
    registry = SimpleNamespace(inspect=lambda **kw: None)
    with pytest.raises(PermissionError, match="disabled"):
        dispatch_lab_endpoint_action(
            store=None, action=action, decision=decision,
            approval_id=None, response_mode="SUPERVISED",
            operator_execution_enabled=True, protection_registry=registry,
        )


def test_remaining_three_actions_fail_closed(monkeypatch):
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "true")
    for action_type in ("isolate_host", "suspend_user_session", "reset_password"):
        with pytest.raises(PermissionError, match="No verified lab"):
            dispatch_lab_endpoint_action(
                store=None, action=SimpleNamespace(action_type=action_type),
                decision=SimpleNamespace(outcome="AUTO_ALLOWED"),
                approval_id=None, response_mode="SUPERVISED",
                operator_execution_enabled=True, protection_registry=None,
            )


def test_approval_required_never_bypassed(monkeypatch):
    monkeypatch.setenv("AUTONOMOUS_RESPONSE_ENABLED", "true")
    monkeypatch.setenv("ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED", "true")
    monkeypatch.setenv("ATHENASEC_ENDPOINT_DISPATCH_ENABLED", "true")
    registry = SimpleNamespace(inspect=lambda **kw: None)
    with pytest.raises(PermissionError, match="approval required"):
        dispatch_lab_endpoint_action(
            store=None, action=SimpleNamespace(action_type="kill_process"),
            decision=SimpleNamespace(outcome="APPROVAL_REQUIRED"),
            approval_id=None, response_mode="SUPERVISED",
            operator_execution_enabled=True, protection_registry=registry,
        )
