FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN useradd --uid 10001 --create-home responder

WORKDIR /opt/athenasec

COPY worker.py .
COPY cortex_endpoint_worker.py .
COPY cortex_relay.py .
COPY signed_dispatch.py .
COPY wazuh_transport.py .
COPY action_auth.py .
COPY secure_receiver.py .
COPY agent_receiver.py .

RUN pip install --no-cache-dir httpx==0.28.1

USER 1001:1001

ENTRYPOINT ["python", "/opt/athenasec/cortex_endpoint_worker.py", "/job"]
