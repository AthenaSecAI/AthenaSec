ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE}
COPY --chown=0:0 --chmod=0444 worker.py /worker.py
USER 1001:1001
ENTRYPOINT ["python", "/worker.py", "/job"]
