import httpx
import pytest

from app.services.cortex.cortex_client import HttpCortexClient


def make_client(final_status="Success", report=None, job_data="198.18.0.10"):
    if report is None:
        report = {
            "success": True,
            "full": {
                "target": "198.18.0.10",
                "blocked": True,
            },
        }

    calls = []

    def transport(request):
        calls.append((request.method, request.url.path))

        if request.method == "POST":
            return httpx.Response(200, json={
                "id": "job-test-001",
                "status": "Waiting",
                "data": "198.18.0.10",
            })

        return httpx.Response(200, json={
            "id": "job-test-001",
            "status": final_status,
            "data": job_data,
            "errorMessage": "worker failed",
            "report": report,
        })

    client = HttpCortexClient(
        base_url="http://cortex:9001",
        api_key="test-key",
        responder_id="TestResponder",
        http_client=httpx.Client(
            transport=httpx.MockTransport(transport)
        ),
    )
    return client, calls


def test_waiting_job_requires_final_success_report():
    client, calls = make_client()
    result = client.run_responder("block_ip", "198.18.0.10")
    assert result["success"] is True
    assert result["full"]["blocked"] is True
    assert result["cortex_job_id"] == "job-test-001"
    assert ("GET", "/api/job/job-test-001/report") in calls


def test_failed_job_must_not_be_recorded_as_completed():
    client, _ = make_client(final_status="Failure")
    with pytest.raises(RuntimeError, match="failed"):
        client.run_responder("block_ip", "198.18.0.10")


def test_missing_final_report_fails_closed():
    client, _ = make_client(report={})
    with pytest.raises(RuntimeError):
        client.run_responder("block_ip", "198.18.0.10")


def test_report_failure_fails_closed():
    client, _ = make_client(report={
        "success": False,
        "full": {"target": "198.18.0.10", "blocked": False},
    })
    with pytest.raises(RuntimeError):
        client.run_responder("block_ip", "198.18.0.10")


def test_wrong_job_target_fails_closed():
    client, _ = make_client(job_data="198.18.0.99")
    with pytest.raises(RuntimeError, match="target"):
        client.run_responder("block_ip", "198.18.0.10")
