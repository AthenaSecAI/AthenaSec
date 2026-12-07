import base64
import json
import os
import secrets
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from action_auth import sign_action
from secure_receiver import parse_authorized_message

KEY = b"endpoint-test-signing-key-at-least-32-bytes"


def action():
    return {
        "version": 1,
        "action_id": "PACT-001",
        "action": "isolate_host",
        "agent_id": "001",
        "target_type": "endpoint",
        "target": "endpoint-001",
        "parameters": {"duration_minutes": 30},
    }


def message(document):
    encoded = base64.urlsafe_b64encode(
        json.dumps(document).encode("utf-8")
    ).decode("ascii")

    return {
        "version": 1,
        "command": "add",
        "parameters": {"extra_args": [encoded]},
    }


@pytest.fixture
def configured(tmp_path, monkeypatch):
    key_file = tmp_path / "key"
    agent_file = tmp_path / "agent-id"

    key_file.write_bytes(KEY)
    agent_file.write_text("001")

    key_file.chmod(0o600)
    agent_file.chmod(0o600)

    monkeypatch.setenv("ATHENASEC_ENDPOINT_KEY_FILE", str(key_file))
    monkeypatch.setenv("ATHENASEC_ENDPOINT_AGENT_ID_FILE", str(agent_file))
    monkeypatch.setenv(
        "ATHENASEC_ENDPOINT_REPLAY_DB",
        str(tmp_path / "replay.sqlite"),
    )

    return key_file, agent_file


def signed(now=None):
    return sign_action(
        action(),
        key=KEY,
        nonce=secrets.token_hex(16),
        now=int(time.time()) - 1 if now is None else now,
    )


def test_signed_action_accepted(configured):
    result = parse_authorized_message(message(signed()))
    assert result == action()


def test_unsigned_action_rejected(configured):
    with pytest.raises(PermissionError):
        parse_authorized_message(message(action()))


def test_replay_rejected(configured):
    request = message(signed())
    parse_authorized_message(request)

    with pytest.raises(PermissionError, match="Replayed"):
        parse_authorized_message(request)


def test_tampered_target_rejected(configured):
    document = signed()
    document["target"] = "another-endpoint"

    with pytest.raises(PermissionError):
        parse_authorized_message(message(document))


def test_wrong_agent_rejected(configured):
    document = signed()
    document["agent_id"] = "002"

    with pytest.raises(PermissionError):
        parse_authorized_message(message(document))


def test_expired_signature_rejected(configured):
    document = signed(now=int(time.time()) - 200)

    with pytest.raises(PermissionError):
        parse_authorized_message(message(document))


def test_missing_key_fails_closed(configured):
    key_file, _ = configured
    key_file.unlink()

    with pytest.raises(OSError):
        parse_authorized_message(message(signed()))


def test_insecure_key_permissions_rejected(configured):
    key_file, _ = configured
    key_file.chmod(0o644)

    with pytest.raises(PermissionError):
        parse_authorized_message(message(signed()))


def test_unexpected_signed_field_rejected(configured):
    document = signed()
    document["unexpected"] = "value"

    with pytest.raises(PermissionError):
        parse_authorized_message(message(document))


def test_receiver_still_does_not_execute(configured, monkeypatch, capsys):
    from io import StringIO
    from agent_receiver import main

    monkeypatch.setattr(
        sys, "stdin",
        StringIO(json.dumps(message(signed())) + "\n"),
    )

    assert main() == 0

    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "VALIDATED_NOT_EXECUTED"
    assert result["success"] is False


def test_receiver_rejects_unsigned(configured, monkeypatch, capsys):
    from io import StringIO
    from agent_receiver import main

    monkeypatch.setattr(
        sys, "stdin",
        StringIO(json.dumps(message(action())) + "\n"),
    )

    assert main() == 1

    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "REJECTED"
