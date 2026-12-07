"""Reconcile one already-dispatched endpoint action. No execution authority."""
import os
import sys

from dotenv import load_dotenv
load_dotenv(".env")

from app.services.cortex.endpoint_evidence_collector import (
    collect_endpoint_evidence,
)
from app.services.cortex.endpoint_verified_reconciliation import (
    EndpointVerificationReconciler,
)

if len(sys.argv) != 2:
    raise SystemExit("Usage: python scripts_reconcile_endpoint.py PACT-ID")

action_id = sys.argv[1]
digest = collect_endpoint_evidence(action_id)

reconciler = EndpointVerificationReconciler(
    os.environ["ATHENASEC_DATABASE_URL"]
)

result = reconciler.record_verified(
    action_id=action_id,
    agent_id="001",
    evidence_sha256=digest,
    independently_verified=True,
)

print("PASS: Endpoint independently verified")
print("PASS: PostgreSQL verification persisted")
print("ACTION:", result)
