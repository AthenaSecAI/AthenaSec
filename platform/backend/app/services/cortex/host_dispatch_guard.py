"""Read the local dispatch journal and published policy under the application service UID."""
import ipaddress
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from socket import gethostname
from urllib.parse import urlparse

import psycopg

from app.schemas import ActionPolicyDocument, IncidentAlertRecord, ProposedActionRecord
from app.services.approvals.action_approval import build_action_fingerprint
from app.services.cortex.enforcement_binding import canonical_containment, load_enforcement_bindings
from app.services.cortex.host_input_binding import manager_input_binding
from app.services.execution.action_rollback import _rollback_id
from app.services.policy.action_catalogue import ip_policy_match, target_is_protected, technical_block_protection



def one(db, query, args=()):
    rows = db.execute(query, args).fetchmany(2)
    if len(rows) != 1:
        raise PermissionError("Missing or ambiguous persisted authorization")
    return rows[0]


def authorize(db, job_id, operation, target, roles, hostname, enrollment=None, *, grant=None):
    dispatch, responder = one(db, "SELECT response_action_id,responder_id FROM cortex_dispatches WHERE job_id=%s", (job_id,))
    expected = roles[operation] if enrollment is None else enrollment.responders[0 if operation == "block_ip" else 2]
    if responder != expected:
        raise PermissionError("Wrong responder")
    if operation == "unblock_ip":
        if grant is not None:
            one(db, "SELECT 1 FROM proposed_actions WHERE proposed_action_id=%s AND payload::jsonb->>'target'=%s",
                (grant["action_id"], target))
        rows = db.execute("""
            SELECT a.response_action_id,v.verification_id,v.status,e.status,e.payload,p.proposed_action_id
            FROM response_actions a JOIN proposed_actions p USING(proposed_action_id)
            JOIN action_verifications v USING(response_action_id)
            LEFT JOIN containment_expiries e USING(response_action_id)
            WHERE p.payload::jsonb->>'target'=%s AND p.payload::jsonb->>'action_type'='block_ip'
              AND a.status='completed'
              AND p.payload::jsonb #>> '{parameters,enforcement_binding}' IS NOT DISTINCT FROM %s
              AND NOT EXISTS (SELECT 1 FROM action_rollbacks b WHERE b.rollback_id=%s)
        """, (target, enrollment.pin if enrollment else None, dispatch)).fetchall()
        for action_id, verification_id, verified, status, raw, proposal_id in rows:
            if grant is not None and proposal_id != grant["action_id"]:
                continue
            key = _rollback_id(response_action_id=action_id, verification_id=verification_id, rollback_action_type="unblock_ip")
            if key == dispatch and (verified != "SUCCESS" or (status == "CLAIMED" and
                    datetime.fromisoformat(json.loads(raw)["lease_expires_at"]) > datetime.now(timezone.utc))):
                other = db.execute("""SELECT 1 FROM containment_expiries
                    WHERE response_action_id<>%s AND status<>'COMPLETED' AND payload::jsonb->>'target'=%s LIMIT 1""",
                    (action_id,target)).fetchone()
                if other:
                    raise PermissionError("Another containment still requires this address")
                return
        raise PermissionError("Restoration has no current matching obligation")

    raw, alert, approval_id, outcome, version, decision, risk, incident_risk = one(db, """
        SELECT p.payload,h.payload,a.approval_id,q.outcome,q.payload::jsonb->>'action_policy_version',
               q.decision_id,r.payload,ir.payload
        FROM response_actions a JOIN proposed_actions p USING(proposed_action_id,incident_id)
        JOIN incident_investigations i USING(investigation_id,incident_id)
        JOIN incident_alerts h ON h.alert_id=i.primary_alert_id AND h.incident_id=i.incident_id
        JOIN incident_policy_decisions q USING(proposed_action_id)
        JOIN action_risk_assessments r USING(proposed_action_id)
        JOIN incident_risk_assessments ir ON ir.investigation_id=i.investigation_id AND ir.incident_id=i.incident_id
        WHERE a.response_action_id=%s AND a.status='started' AND q.incident_id=p.incident_id
          AND EXISTS (SELECT 1 FROM investigations s WHERE s.alert_id=h.alert_id
              AND s.payload::jsonb->>'investigation_id'=p.investigation_id
              AND s.payload::jsonb #> '{analysis_verification,verified}'='true'::jsonb
              AND s.payload::jsonb #> '{evidence_sufficiency,sufficient}'='true'::jsonb)
          AND a.created_at BETWEEN CURRENT_TIMESTAMP - interval '120 seconds' AND CURRENT_TIMESTAMP
    """, (dispatch,))
    props = ProposedActionRecord.model_validate_json(raw)
    origin = IncidentAlertRecord.model_validate_json(alert)
    policy_version, document = one(db, "SELECT version,document FROM action_policy_versions ORDER BY version DESC LIMIT 1")
    policy = ActionPolicyDocument.model_validate(dict(json.loads(document), version=policy_version, is_default=False))
    if grant is not None and (grant["policy_version"] != policy_version
            or grant["action_id"] != props.proposed_action_id
            or grant["duration_minutes"] != props.parameters.get("duration_minutes")):
        raise PermissionError("Stale or mismatched remote firewall policy authorization")
    parsed = canonical_containment(target, props.target_type)
    addresses = tuple(parsed) if props.target_type == "network" else (parsed,)
    keys = {"duration_minutes", "enforcement_binding"} if enrollment else {"duration_minutes"}
    entry, = [item for item in policy.whitelist if item.enabled and item.action == "block_ip"]
    if (props.target != target or (not enrollment and props.target_type != "ip") or props.action_type != "block_ip"
            or set(props.parameters) != keys or not props.reversible or props.rollback_action_type != "unblock_ip"
            or props.rollback_parameters != {} or str(policy_version) != version
            or any(item.enabled and item.action == "block_ip" for item in policy.blacklist)
            or not all(any(address in ipaddress.ip_network(s) for s in policy.authorized_block_targets or ()) for address in addresses)
            or any(technical_block_protection(str(a)) or target_is_protected(str(a), policy.never_block)
                   or ip_policy_match(policy, str(a)) == "whitelist" for a in addresses)):
        raise PermissionError("Published scope, version or target mismatch")
    if enrollment:
        if (enrollment.pin != props.parameters["enforcement_binding"] or origin.source != "wazuh"
                or not enrollment.matches(origin.metadata, target, props.target_type, hostname)
                or outcome != "APPROVAL_REQUIRED" or not approval_id):
            raise PermissionError("Untrusted enrolled action")
    else:
        binding, error = manager_input_binding(origin, target, hostname, local_executor=True)
        if error or not binding:
            raise PermissionError("Untrusted INPUT origin")
    control = json.loads(one(db, "SELECT payload FROM runtime_control_state")[0])
    registry = json.loads(one(db, "SELECT payload FROM target_protection_state")[0])
    if not control["operator_execution_enabled"] or control["response_mode"] not in {"SUPERVISED","AUTONOMOUS"}:
        raise PermissionError("Execution stopped")
    if registry["protected_ips"] or registry["allowlisted_ips"]:
        raise PermissionError("Legacy network protections must be imported before execution")
    action_risk = json.loads(risk)
    duration = props.parameters["duration_minutes"]
    if (type(duration) is not int or not 1 <= duration <= entry.limits.max_minutes
            or (props.target_type == "network" and duration > 5)
            or json.loads(incident_risk)["score"] < entry.limits.min_risk or action_risk["protected_target"]):
        raise PermissionError("Action exceeds policy limits")
    if outcome == "AUTO_ALLOWED":
        if (duration > 5 or approval_id or entry.mode != "automatic" or control["response_mode"] != "AUTONOMOUS"
                or action_risk["requires_approval"] or action_risk["score"] > 24 or action_risk["blast_radius"] != "single"
                or not action_risk["reversible"] or ip_policy_match(policy, target) == "blacklist"):
            raise PermissionError("Automatic authorization mismatch")
    elif outcome == "APPROVAL_REQUIRED":
        one(db, """SELECT approval_id FROM approval_requests WHERE approval_id=%s AND policy_decision_id=%s
            AND proposed_action_id=%s AND incident_id=%s AND status='APPROVED' AND action_fingerprint=%s
            AND expires_at>CURRENT_TIMESTAMP""", (approval_id,decision,props.proposed_action_id,props.incident_id,build_action_fingerprint(props)))
    else:
        raise PermissionError("Execution denied")


def main():
    checking = sys.argv[1:] == ["--check"]
    if os.geteuid() == 0 or (not checking and len(sys.argv) not in {4, 5}):
        return 1
    if not checking:
        job, operation, target = sys.argv[1:4]
        if not re.fullmatch(r"[A-Za-z0-9_-]{5,128}", job) or operation not in {"block_ip","unblock_ip"}:
            return 1
    config = json.loads(sys.stdin.buffer.read(16384))
    dsn = config["ATHENASEC_DATABASE_URL"]
    if urlparse(dsn).hostname not in {"127.0.0.1","localhost",None}:
        return 1
    roles = {op:config["CORTEX_"+op.upper()+"_RESPONDER_ID"] for op in ("block_ip","unblock_ip")}
    with psycopg.connect(dsn, connect_timeout=2, options="-c default_transaction_read_only=on -c statement_timeout=1500", autocommit=True) as db:
        if checking:
            one(db, "SELECT version FROM action_policy_versions ORDER BY version DESC LIMIT 1")
            one(db, "SELECT version FROM runtime_control_state")
            registry = json.loads(one(db, "SELECT payload FROM target_protection_state")[0])
            if registry["protected_ips"] or registry["allowlisted_ips"]:
                return 1
            return 0 if len(set(roles.values())) == 2 and all(roles.values()) else 1
        # A fast Cortex worker can start before the submission callback records its job.
        for attempt in range(10):
            if db.execute("SELECT 1 FROM cortex_dispatches WHERE job_id=%s", (job,)).fetchone():
                break
            time.sleep(.1)
        with db.transaction():
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            enrollment = None
            if len(sys.argv) == 5:
                enrollment, = [route for route in load_enforcement_bindings().values()
                               if route.enforcement_id == sys.argv[4] and route.kind == "local_input"]
            authorize(db, job, operation, target, roles, gethostname(), enrollment)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(1)
