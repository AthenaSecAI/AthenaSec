import copy
import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from action_auth import sign_action, verify_action

KEY = b"test-only-authorization-key-32-bytes-long"


def payload():
    return {
        "version": 1,
        "action_id": "PACT-001",
        "action": "isolate_host",
        "agent_id": "001",
        "target_type": "endpoint",
        "target": "endpoint-001",
        "parameters": {"duration_minutes": 30},
    }


def signed(now=1000):
    return sign_action(
        payload(),
        key=KEY,
        nonce=secrets.token_hex(16),
        now=now,
    )


def check(document, tmp_path, **kwargs):
    return verify_action(
        document,
        key=kwargs.pop("key", KEY),
        expected_agent_id=kwargs.pop("agent_id", "001"),
        replay_db=tmp_path / "nonces.sqlite",
        now=kwargs.pop("now", 1001),
        **kwargs,
    )


def test_valid_exact_action(tmp_path):
    document = signed()
    assert check(document, tmp_path) == payload()


def test_replay_denied(tmp_path):
    document = signed()
    check(document, tmp_path)
    with pytest.raises(PermissionError, match="Replayed"):
        check(document, tmp_path)


@pytest.mark.parametrize("field,changed", [
    ("action_id", "PACT-002"),
    ("action", "reset_password"),
    ("agent_id", "002"),
    ("target", "endpoint-002"),
    ("target_type", "account"),
])
def test_tampering_denied(tmp_path, field, changed):
    document = signed()
    document[field] = changed
    with pytest.raises(PermissionError):
        check(document, tmp_path)


def test_duration_tampering_denied(tmp_path):
    document = signed()
    document["parameters"]["duration_minutes"] = 240
    with pytest.raises(PermissionError):
        check(document, tmp_path)


def test_wrong_agent_denied(tmp_path):
    with pytest.raises(PermissionError, match="Agent identity"):
        check(signed(), tmp_path, agent_id="002")


def test_expired_authorization_denied(tmp_path):
    with pytest.raises(PermissionError, match="Expired"):
        check(signed(), tmp_path, now=1201)


def test_future_authorization_denied(tmp_path):
    with pytest.raises(PermissionError, match="Expired"):
        check(signed(now=2000), tmp_path)


def test_missing_authorization_denied(tmp_path):
    with pytest.raises(PermissionError):
        check(payload(), tmp_path)


def test_wrong_key_denied(tmp_path):
    with pytest.raises(PermissionError):
        check(
            signed(),
            tmp_path,
            key=b"another-test-key-longer-than-32-bytes",
        )


def test_invalid_signature_denied(tmp_path):
    document = signed()
    document["authorization"]["signature"] = "0" * 64
    with pytest.raises(PermissionError):
        check(document, tmp_path)


def test_replay_survives_new_verifier_call(tmp_path):
    document = signed()
    check(document, tmp_path)
    with pytest.raises(PermissionError, match="Replayed"):
        verify_action(
            document,
            key=KEY,
            expected_agent_id="001",
            replay_db=tmp_path / "nonces.sqlite",
            now=1002,
        )


def test_invalid_nonce_denied():
    with pytest.raises(ValueError):
        sign_action(
            payload(),
            key=KEY,
            nonce="../invalid",
            now=1000,
        )
