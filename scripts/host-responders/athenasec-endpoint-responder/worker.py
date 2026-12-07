#!/usr/bin/env python3
"""AthenaSec Cortex endpoint responder: validated, fail-closed dispatch."""
import json
import re
import sys
from pathlib import Path

ACTIONS = {
    "isolate_host": ("endpoint", True),
    "suspend_user_session": ("account", True),
    "kill_process": ("process", False),
    "quarantine_file": ("file", False),
    "reset_password": ("account", False),
    "lock_account": ("account", False),
}

MAX_DURATION = {
    "isolate_host": 240,
    "suspend_user_session": 60,
}

IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
PID = re.compile(r"^[1-9][0-9]{0,8}$")
SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


class EndpointExecutionUnavailable(RuntimeError):
    pass


def validate(job):
    if not isinstance(job, dict):
        raise ValueError("Invalid Cortex job")

    config = job.get("config")
    if not isinstance(config, dict):
        raise ValueError("Missing responder configuration")

    action = config.get("action")
    if action not in ACTIONS:
        raise ValueError("Unsupported action")

    expected_type, temporary = ACTIONS[action]
    if job.get("dataType") != "other":
        raise ValueError("Endpoint actions require structured data")

    data = job.get("data")
    if not isinstance(data, dict):
        raise ValueError("Structured data required")

    if set(data) != {"target_type", "target", "parameters", "agent_id"}:
        raise ValueError("Unexpected or missing action fields")

    target_type = data["target_type"]
    target = data["target"]
    agent_id = data["agent_id"]
    parameters = data["parameters"]

    if target_type != expected_type:
        raise ValueError("Target type mismatch")

    if not isinstance(agent_id, str) or not IDENTIFIER.fullmatch(agent_id):
        raise ValueError("Invalid Wazuh agent ID")

    if not isinstance(target, str):
        raise ValueError("Invalid target")

    if action == "kill_process":
        if not PID.fullmatch(target):
            raise ValueError("Invalid PID")
    elif action == "quarantine_file":
        if not SHA256.fullmatch(target):
            raise ValueError("Invalid SHA256")
    elif not IDENTIFIER.fullmatch(target):
        raise ValueError("Invalid target identifier")

    if not isinstance(parameters, dict):
        raise ValueError("Invalid action parameters")

    if temporary:
        if set(parameters) != {"duration_minutes"}:
            raise ValueError("Duration required")
        duration = parameters["duration_minutes"]
        if (
            isinstance(duration, bool)
            or not isinstance(duration, int)
            or not 1 <= duration <= MAX_DURATION[action]
        ):
            raise ValueError("Invalid containment duration")
    elif parameters:
        raise ValueError("Unexpected parameters")

    return {
        "action": action,
        "agent_id": agent_id,
        "target_type": target_type,
        "target": target,
        "parameters": parameters,
    }


def dispatch(validated_action):
    # A real endpoint transport must provide authenticated authorization,
    # independent verification, audit, and rollback before execution.
    raise EndpointExecutionUnavailable(
        "Trusted endpoint execution adapter is not configured"
    )


def execute(job):
    validated = validate(job)
    return dispatch(validated)


def main():
    if len(sys.argv) != 2:
        return 1

    root = Path(sys.argv[1])
    if not root.is_dir():
        return 1

    input_path = root / "input" / "input.json"
    output_path = root / "output" / "output.json"

    try:
        job = json.loads(input_path.read_text(encoding="utf-8"))
        report = execute(job)
        status = 0
    except Exception as exc:
        report = {
            "success": False,
            "errorMessage": type(exc).__name__,
        }
        status = 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report), encoding="utf-8")
    return status


if __name__ == "__main__":
    sys.exit(main())
