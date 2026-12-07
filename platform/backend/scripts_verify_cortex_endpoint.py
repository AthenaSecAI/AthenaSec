"""Verify a Cortex-dispatched action against independent endpoint evidence."""

import os
import sys
import time
from datetime import datetime, timezone

import psycopg
from dotenv import load_dotenv

from app.services.cortex.endpoint_evidence_collector import (
    collect_endpoint_evidence,
)
from app.services.cortex.endpoint_verified_reconciliation import (
    EndpointVerificationReconciler,
)

load_dotenv(".env")

if len(sys.argv) != 2:
    raise SystemExit("Usage: python scripts_verify_cortex_endpoint.py PACT-ID")

action_id = sys.argv[1]

with psycopg.connect(os.environ["ATHENASEC_DATABASE_URL"]) as db:
    approval = db.execute("""
        SELECT status, expires_at
        FROM approval_requests
        WHERE proposed_action_id = %s
    """, (action_id,)).fetchall()

    if len(approval) != 1 or approval[0][0] != "APPROVED":
        raise SystemExit("STOP: Exact-action approval missing")

    dispatch = db.execute("""
        SELECT status, cortex_job_id
        FROM endpoint_dispatch_attempts
        WHERE action_id = %s
    """, (action_id,)).fetchone()

    if (
        not dispatch
        or dispatch[0] != "DISPATCHED_UNVERIFIED"
        or not dispatch[1]
    ):
        raise SystemExit("STOP: No confirmed Cortex dispatch")

print("PASS: Approved action and Cortex dispatch found")

deadline = time.monotonic() + 30

while True:
    try:
        digest = collect_endpoint_evidence(action_id)
        break
    except Exception:
        if time.monotonic() >= deadline:
            raise SystemExit(
                "NOT VERIFIED: Endpoint evidence unavailable or invalid"
            )
        time.sleep(2)

reconciler = EndpointVerificationReconciler(
    os.environ["ATHENASEC_DATABASE_URL"]
)

reconciler.record_verified(
    action_id=action_id,
    agent_id="001",
    evidence_sha256=digest,
    independently_verified=True,
)

print("PASS: Endpoint independently verified")
print("PASS: PostgreSQL verification persisted")
print("ACTION:", action_id)
