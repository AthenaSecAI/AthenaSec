"""Fail-closed authorization boundary for Wazuh endpoint messages.

This module validates signatures and replay protection.
It does not authorize policy decisions or execute endpoint actions.
"""
import base64
import binascii
import json
import os
import re
import stat
from pathlib import Path

from action_auth import verify_action
from agent_receiver import parse_message

DEFAULT_KEY_FILE = "/etc/athenasec/secrets/endpoint/signing-key"
DEFAULT_AGENT_FILE = "/etc/athenasec/secrets/endpoint/agent-id"
DEFAULT_REPLAY_DB = "/var/lib/athenasec/endpoint/replay.sqlite"

AGENT_ID = re.compile(r"^[0-9]{3,8}$")


def read_protected_file(path):
    path = Path(path)
    info = path.lstat()

    if not stat.S_ISREG(info.st_mode):
        raise PermissionError("Protected configuration must be a regular file")

    if info.st_mode & 0o077:
        raise PermissionError("Protected configuration permissions are unsafe")

    if info.st_uid not in (0, os.geteuid()):
        raise PermissionError("Protected configuration owner is untrusted")

    return path.read_bytes().strip()


def parse_authorized_message(message):
    if not isinstance(message, dict):
        raise ValueError("Invalid Wazuh message")

    if message.get("version") != 1 or message.get("command") != "add":
        raise ValueError("Invalid Wazuh command")

    parameters = message.get("parameters")
    if not isinstance(parameters, dict):
        raise ValueError("Invalid Wazuh parameters")

    arguments = parameters.get("extra_args")
    if not isinstance(arguments, list) or len(arguments) != 1:
        raise ValueError("Expected one action argument")

    encoded = arguments[0]
    if not isinstance(encoded, str) or not 1 <= len(encoded) <= 8192:
        raise ValueError("Invalid action argument")

    try:
        raw = base64.b64decode(
            encoded.encode("ascii"),
            altchars=b"-_",
            validate=True,
        )
        document = json.loads(raw)
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise ValueError("Invalid action encoding") from exc

    key = read_protected_file(os.environ.get(
        "ATHENASEC_ENDPOINT_KEY_FILE", DEFAULT_KEY_FILE
    ))
    agent_id = read_protected_file(os.environ.get(
        "ATHENASEC_ENDPOINT_AGENT_ID_FILE", DEFAULT_AGENT_FILE
    )).decode("ascii")

    if not AGENT_ID.fullmatch(agent_id) or agent_id == "000":
        raise PermissionError("Invalid trusted local agent identity")

    verified = verify_action(
        document,
        key=key,
        expected_agent_id=agent_id,
        replay_db=os.environ.get(
            "ATHENASEC_ENDPOINT_REPLAY_DB", DEFAULT_REPLAY_DB
        ),
    )

    # Reuse the existing strict seven-field action contract.
    unsigned = base64.urlsafe_b64encode(
        json.dumps(verified, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")

    sanitized = {
        "version": 1,
        "command": "add",
        "parameters": {"extra_args": [unsigned]},
    }

    return parse_message(sanitized)
