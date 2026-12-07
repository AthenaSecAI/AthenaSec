FROM python:3.12-slim
WORKDIR /opt/athenasec
RUN groupadd -g 1001 cortexworker && useradd -u 1001 -g 1001 -M cortexworker \
    && pip install --no-cache-dir "httpx>=0.27,<1"
COPY --chown=1001:1001 cortex_endpoint_worker.py cortex_relay.py wazuh_transport.py worker.py ./
USER 1001:1001
ENTRYPOINT ["python", "/opt/athenasec/cortex_endpoint_worker.py", "/job"]
