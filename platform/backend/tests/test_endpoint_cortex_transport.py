"""Mock-only transport tests. They never perform real endpoint operations."""
import httpx
import pytest

from app.services.cortex.endpoint_cortex_transport import (
    EndpointCortexTransport, EndpointDispatchNotVerified, RESPONDERS,
)


def signed():
    return {
        "version": 1,
        "action_id": "PACT-001",
        "action": "isolate_host",
        "agent_id": "001",
        "target_type": "endpoint",
        "target": "endpoint-001",
        "parameters": {"duration_minutes": 1},
        "authorization": {
            "issued_at": 10, "expires_at": 20,
            "nonce": "a" * 32, "signature": "b" * 64,
        },
    }


def make_client(*, status="Success", report=None):
    sent=[]
    if report is None:
        report={"success": True, "full": {
            "status": "DISPATCHED_UNVERIFIED", "agent_id": "001", "action_id": "PACT-001"
        }, "operations": []}
    def handler(request):
        if request.method == "POST":
            import json
            sent.append(json.loads(request.content))
            return httpx.Response(200, json={"id": "test-job"})
        if request.url.path.endswith("/report"):
            return httpx.Response(200, json={
                "id": "test-job",
                "_id": "test-job",
                "workerId": RESPONDERS["isolate_host"],
                "workerDefinitionId": RESPONDERS["isolate_host"],
                "workerName": RESPONDERS["isolate_host"],
                "status": status,
                "report": report,
            })
        return httpx.Response(200, json={"status": status})
    transport=EndpointCortexTransport(
        base_url="https://cortex.example", api_key="test",
        responder_ids={k:v for k,v in RESPONDERS.items()},
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _: None,
    )
    return transport,sent


def test_exact_signed_envelope_yields_only_unverified_dispatch():
    transport, sent=make_client()
    result=transport.dispatch_pre_authorized(document=signed())
    assert result["status"] == "DISPATCHED_UNVERIFIED"
    assert "verified" not in result
    assert sent[0]["data"]["signed_document"] == signed()
    assert sent[0]["data"]["job"]["config"]["action"] == "isolate_host"


@pytest.mark.parametrize("field", ["authorization", "agent_id", "parameters", "action_id"])
def test_invalid_envelope_never_posts(field):
    transport, sent=make_client()
    doc=signed()
    doc.pop(field)
    with pytest.raises(PermissionError):
        transport.dispatch_pre_authorized(document=doc)
    assert sent == []


def test_failed_job_is_never_execution_success():
    transport,_=make_client(status="Failure")
    with pytest.raises(EndpointDispatchNotVerified):
        transport.dispatch_pre_authorized(document=signed())


def test_mismatched_report_is_rejected():
    transport,_=make_client(report={"success":True,"full":{
        "status":"DISPATCHED_UNVERIFIED", "agent_id":"002", "action_id":"PACT-001"
    },"operations":[]})
    with pytest.raises(EndpointDispatchNotVerified):
        transport.dispatch_pre_authorized(document=signed())


def test_incomplete_responder_configuration_rejected():
    with pytest.raises(ValueError, match="five"):
        EndpointCortexTransport(base_url="https://cortex.example",api_key="test", responder_ids={})
