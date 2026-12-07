import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from worker import ACTIONS, validate, execute, EndpointExecutionUnavailable


def make_job(action):
    target_type, temporary = ACTIONS[action]
    target = {
        "endpoint": "endpoint-001",
        "account": "test-user",
        "process": "1234",
        "file": "a" * 64,
    }[target_type]

    return {
        "dataType": "other",
        "config": {"action": action},
        "data": {
            "target_type": target_type,
            "target": target,
            "agent_id": "001",
            "parameters": (
                {"duration_minutes": 30} if temporary else {}
            ),
        },
    }


@pytest.mark.parametrize("action", sorted(ACTIONS))
def test_valid_action_contract(action):
    job = make_job(action)
    assert validate(job)["action"] == action


@pytest.mark.parametrize("action", sorted(ACTIONS))
def test_all_actions_fail_closed_without_endpoint_adapter(action):
    with pytest.raises(EndpointExecutionUnavailable):
        execute(make_job(action))


@pytest.mark.parametrize("action", sorted(ACTIONS))
def test_rejects_unknown_fields(action):
    job = make_job(action)
    job["data"]["command"] = "anything"
    with pytest.raises(ValueError):
        validate(job)


@pytest.mark.parametrize("action", sorted(ACTIONS))
def test_rejects_missing_agent(action):
    job = make_job(action)
    job["data"]["agent_id"] = ""
    with pytest.raises(ValueError):
        validate(job)


def test_rejects_shell_target():
    job = make_job("suspend_user_session")
    job["data"]["target"] = "user; rm -rf /"
    with pytest.raises(ValueError):
        validate(job)


def test_rejects_invalid_duration():
    job = make_job("isolate_host")
    job["data"]["parameters"]["duration_minutes"] = 9999
    with pytest.raises(ValueError):
        validate(job)


def test_rejects_boolean_duration():
    job = make_job("isolate_host")
    job["data"]["parameters"]["duration_minutes"] = True
    with pytest.raises(ValueError):
        validate(job)


def test_rejects_unknown_action():
    job = make_job("kill_process")
    job["config"]["action"] = "execute_command"
    with pytest.raises(ValueError):
        validate(job)


def test_rejects_arbitrary_file_path():
    job = make_job("quarantine_file")
    job["data"]["target"] = "/etc/passwd"
    with pytest.raises(ValueError):
        validate(job)
