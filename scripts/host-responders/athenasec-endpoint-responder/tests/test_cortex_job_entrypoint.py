from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parents[1] / "Dockerfile"


def test_cortex_job_mount_entrypoint():
    text = DOCKERFILE.read_text()
    assert (
        'ENTRYPOINT ["python", '
        '"/opt/athenasec/cortex_endpoint_worker.py", "/job"]'
    ) in text


def test_cortex_job_ownership():
    text = DOCKERFILE.read_text()
    assert "USER 1001:1001" in text
