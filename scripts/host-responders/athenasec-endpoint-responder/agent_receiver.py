#!/usr/bin/env python3
"""Wazuh 4.x Active Response receiver.

Validates the incoming action envelope.
Does not execute endpoint commands.
"""
import base64
import binascii
import json
import re
import sys
import sqlite3

ACTIONS = {
    "isolate_host": ("endpoint", 240),
    "suspend_user_session": ("account", 60),
    "kill_process": ("process", None),
    "quarantine_file": ("file", None),
    "reset_password": ("account", None),
    "lock_account": ("account", None),
}

IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
AGENT_ID = re.compile(r"^[0-9]{3,8}$")
ACTION_ID = re.compile(r"^PACT-[A-Za-z0-9-]{1,100}$")
PID = re.compile(r"^[1-9][0-9]{0,8}$")
HASH = re.compile(r"^[0-9a-fA-F]{64}$")


def parse_message(message):
    if not isinstance(message, dict):
        raise ValueError("Invalid Wazuh message")

    if message.get("version") != 1:
        raise ValueError("Invalid Wazuh protocol version")

    if message.get("command") != "add":
        raise ValueError("Unsupported Wazuh command")

    parameters = message.get("parameters")
    if not isinstance(parameters, dict):
        raise ValueError("Missing Wazuh parameters")

    extra = parameters.get("extra_args")
    if not isinstance(extra, list) or len(extra) != 1:
        raise ValueError("Expected exactly one action argument")

    encoded = extra[0]
    if not isinstance(encoded, str) or not 1 <= len(encoded) <= 8192:
        raise ValueError("Invalid encoded action")

    try:
        raw = base64.b64decode(
            encoded.encode("ascii"),
            altchars=b"-_",
            validate=True,
        )
        action = json.loads(raw)
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise ValueError("Invalid action envelope") from exc

    if not isinstance(action, dict):
        raise ValueError("Action must be an object")

    expected = {
        "version", "action_id", "action", "agent_id",
        "target_type", "target", "parameters",
    }
    if set(action) != expected:
        raise ValueError("Action envelope fields mismatch")

    if type(action["version"]) is not int or action["version"] != 1:
        raise ValueError("Invalid action version")

    action_type = action["action"]
    if action_type not in ACTIONS:
        raise ValueError("Unsupported endpoint action")

    target_type, maximum_duration = ACTIONS[action_type]
    if action["target_type"] != target_type:
        raise ValueError("Target type mismatch")

    if not isinstance(action["action_id"], str) or not ACTION_ID.fullmatch(
        action["action_id"]
    ):
        raise ValueError("Invalid action ID")

    agent_id = action["agent_id"]
    if not isinstance(agent_id, str) or not AGENT_ID.fullmatch(agent_id):
        raise ValueError("Invalid agent identity")
    if agent_id == "000":
        raise ValueError("Manager cannot be targeted")

    target = action["target"]
    if not isinstance(target, str):
        raise ValueError("Invalid target")

    if action_type == "kill_process":
        valid = bool(PID.fullmatch(target))
    elif action_type == "quarantine_file":
        valid = bool(HASH.fullmatch(target))
    else:
        valid = bool(IDENTIFIER.fullmatch(target))

    if not valid:
        raise ValueError("Invalid target identifier")

    options = action["parameters"]
    if not isinstance(options, dict):
        raise ValueError("Invalid action parameters")

    if maximum_duration is None:
        if options:
            raise ValueError("Unexpected action parameters")
    else:
        if set(options) != {"duration_minutes"}:
            raise ValueError("Missing containment duration")
        duration = options["duration_minutes"]
        if (
            type(duration) is not int
            or not 1 <= duration <= maximum_duration
        ):
            raise ValueError("Invalid containment duration")

    return action


def main():
    try:
        line = sys.stdin.readline(16385)
        if not line or len(line) >= 16385:
            raise ValueError("Invalid message length")

        from secure_receiver import parse_authorized_message
        action = parse_authorized_message(json.loads(line))

        # Lab-only first real operation. Other actions remain fail-closed.
        # Never attempt execution when either independent kill switch is off.
        import os
        if (os.getenv("AUTONOMOUS_RESPONSE_ENABLED") == "true"
                and os.getenv("ATHENASEC_ENDPOINT_LAB_EXECUTION_ENABLED") == "true"):
            if action["action"] == "kill_process":
                from lab_kill_process import execute_kill_process, verify_kill_process
                receipt = execute_kill_process(action)
                if not verify_kill_process(action):
                    raise RuntimeError("Process termination not verified")
                receipt = {**receipt, "status": "ENDPOINT_VERIFIED"}
            elif action["action"] == "quarantine_file":
                from lab_quarantine_file import (
                    execute_quarantine_file,
                    verify_quarantine_file,
                    rollback_quarantine_file,
                )
                receipt = execute_quarantine_file(action)
                try:
                    independently_verified = verify_quarantine_file(action)
                except Exception:
                    independently_verified = False
                if not independently_verified:
                    # Best-effort rollback; never claim success on failure.
                    try:
                        rollback_quarantine_file(action)
                    except Exception:
                        pass
                    raise RuntimeError("Quarantine verification failed")
                receipt = {**receipt, "status": "ENDPOINT_VERIFIED"}
            elif action["action"] == "reset_password":
                from lab_reset_password import execute_reset_password, verify_reset_password
                receipt = execute_reset_password(action)
                if not verify_reset_password(action):
                    raise RuntimeError("Password rotation not independently verified")
                receipt = {**receipt, "status": "ENDPOINT_VERIFIED"}
            elif action["action"] == "lock_account":
                from lab_lock_account import execute_lock_account, verify_lock_account
                receipt = execute_lock_account(action)
                if not verify_lock_account(action):
                    raise RuntimeError("Account suspension not independently verified")
                receipt = {**receipt, "status": "ENDPOINT_VERIFIED"}
            elif action["action"] == "suspend_user_session":
                from lab_suspend_user_session import (execute_suspend_user_session,
                    verify_suspend_user_session, rollback_suspend_user_session)
                receipt = execute_suspend_user_session(action)
                if not verify_suspend_user_session(action):
                    try:
                        rollback_suspend_user_session(action)
                    except Exception:
                        pass
                    raise RuntimeError("Session suspension not independently verified")
                receipt = {**receipt, "status": "ENDPOINT_VERIFIED"}
            else:
                raise PermissionError("No real adapter for this endpoint action")
            print(json.dumps({"success": True, **receipt}))
            return 0

        # No-action acknowledgment in the default safe mode.
        print(json.dumps({
            "success": False,
            "status": "VALIDATED_NOT_EXECUTED",
            "action_id": action["action_id"],
            "agent_id": action["agent_id"],
        }))
        return 0

    except (ValueError, TypeError, PermissionError, OSError, RuntimeError, sqlite3.Error):
        print(json.dumps({
            "success": False,
            "status": "REJECTED",
        }))
        return 1


if __name__ == "__main__":
    sys.exit(main())
