from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parents[1] / "Dockerfile"


def test_cortex_job_owner():
    text = DOCKERFILE.read_text()
    assert "USER 1001:1001" in text


def test_cortex_command_not_duplicated():
    text = DOCKERFILE.read_text()
    assert text.count("ENTRYPOINT ") == 1
    assert (
        'ENTRYPOINT ["python", '
        '"/opt/athenasec/cortex_endpoint_worker.py", "/job"]'
    ) in text


def test_cortex_worker_copied():
    text = DOCKERFILE.read_text()
    assert "COPY cortex_endpoint_worker.py ." in text
