import json
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cortex_endpoint_worker import (
    validate_cortex_job,
    process,
    main,
)


def make_job():
    return {
        "dataType": "other",
        "config": {},
        "data": {
            "action_id": "PACT-001",
            "signed_document": {
                "authorization": {"signature": "test"}
            },
            "job": {
                "dataType": "other",
                "config": {"action": "isolate_host"},
                "data": {
                    "agent_id": "001",
                    "target_type": "endpoint",
                    "target": "endpoint-001",
                    "parameters": {"duration_minutes": 30},
                },
            },
        },
    }


@dataclass
class FakeResult:
    status: str = "DISPATCHED_UNVERIFIED"
    agent_id: str = "001"
    action_id: str = "PACT-001"


class FakeDispatcher:
    def __init__(self, result=None):
        self.calls = []
        self.result = result or FakeResult()

    def dispatch(self, job, *, action_id, signed_document):
        self.calls.append((job, action_id, signed_document))
        return self.result


def test_requires_dispatch_service():
    with pytest.raises(RuntimeError, match="unavailable"):
        process(make_job())


def test_dispatch_adapter_receives_exact_document():
    dispatcher = FakeDispatcher()
    document = make_job()

    report = process(document, dispatcher=dispatcher)

    assert report["success"] is True
    assert report["full"]["status"] == "DISPATCHED_UNVERIFIED"
    assert len(dispatcher.calls) == 1
    assert dispatcher.calls[0][1] == "PACT-001"
    assert dispatcher.calls[0][2] == document["data"]["signed_document"]


@pytest.mark.parametrize("field", [
    "job", "signed_document", "action_id"
])
def test_missing_field_rejected(field):
    document = make_job()
    del document["data"][field]

    with pytest.raises(ValueError):
        validate_cortex_job(document)


def test_rejects_extra_configuration():
    document = make_job()
    document["config"]["command"] = "anything"

    with pytest.raises(ValueError):
        validate_cortex_job(document)


def test_rejects_missing_signature_document():
    document = make_job()
    document["data"]["signed_document"] = None

    with pytest.raises(PermissionError):
        validate_cortex_job(document)


def test_rejects_mismatched_dispatch_agent():
    dispatcher = FakeDispatcher(
        FakeResult(agent_id="002")
    )

    with pytest.raises(RuntimeError, match="mismatch"):
        process(make_job(), dispatcher=dispatcher)


def test_rejects_mismatched_dispatch_action():
    dispatcher = FakeDispatcher(
        FakeResult(action_id="PACT-999")
    )

    with pytest.raises(RuntimeError, match="mismatch"):
        process(make_job(), dispatcher=dispatcher)


def test_rejects_unverified_status():
    dispatcher = FakeDispatcher(
        FakeResult(status="COMPLETED")
    )

    with pytest.raises(RuntimeError, match="mismatch"):
        process(make_job(), dispatcher=dispatcher)


def test_worker_fails_closed_without_dispatcher(tmp_path):
    (tmp_path / "input").mkdir()

    (tmp_path / "input" / "input.json").write_text(
        json.dumps(make_job()),
        encoding="utf-8",
    )

    assert main(["worker", str(tmp_path)]) == 1

    report = json.loads(
        (tmp_path / "output" / "output.json").read_text()
    )

    assert report["success"] is False


def test_rejects_oversized_job(tmp_path):
    (tmp_path / "input").mkdir()
    (tmp_path / "input" / "input.json").write_bytes(
        b"x" * 65537
    )

    assert main(["worker", str(tmp_path)]) == 1
