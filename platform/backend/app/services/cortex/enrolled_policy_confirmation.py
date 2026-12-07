"""Independently confirm a signed request against current central policy and durable context."""

import hashlib
import hmac
import json
import re
import time
from socket import gethostname

import psycopg

from app.services.approvals.action_approval import approval_matches_action
from app.services.cortex.endpoint_authorization import canonical
from app.services.cortex.endpoint_authorized_dispatch import read_endpoint_signing_key
from app.services.cortex.enforcement_binding import load_enforcement_bindings
from app.services.cortex.enrolled_dispatch import PRIMARY_MUTATIONS
from app.services.cortex.host_dispatch_guard import authorize, one
from app.services.cortex.remote_firewall_grant import KEY_DIR
from app.services.policy.action_catalogue import is_blacklisted, whitelist_entry

PROOF_DOMAIN = b"athenasec/current-policy/v1\x00"
HEX = re.compile(r"[0-9a-f]{32}")


def _signature(key, payload):
    return hmac.digest(key, canonical(payload), "sha256").hex()


def _valid_timestamp(issued, expires):
    now = int(time.time())
    return (type(issued) is int and type(expires) is int and issued <= now + 5
            and now < expires and 1 <= expires - issued <= 60)


def _firewall(key, grant, database_url):
    required = {"version", "enforcement_id", "operation", "target", "action_id", "duration_minutes",
                "issued_at", "expires_at", "nonce", "signature", "policy_version"}
    if set(grant) != required or grant["version"] != 2 or grant["operation"] not in {"block_ip", "unblock_ip"}:
        raise PermissionError("A versioned remote firewall grant is required")
    signature = grant["signature"]
    body = {name: value for name, value in grant.items() if name != "signature"}
    if not isinstance(signature, str) or not hmac.compare_digest(signature, _signature(key, body)):
        raise PermissionError("Remote firewall grant signature mismatch")
    if not _valid_timestamp(grant["issued_at"], grant["expires_at"]):
        raise PermissionError("Remote firewall grant has expired")
    routes = [entry for entry in load_enforcement_bindings().values()
              if entry.enforcement_id == grant["enforcement_id"] and entry.kind in {"endpoint_firewall", "network_firewall"}]
    if len(routes) != 1:
        raise PermissionError("Remote firewall enrollment unavailable")
    route = routes[0]
    operation = grant["operation"]
    role = route.responders[0 if operation == "block_ip" else 2]
    with psycopg.connect(database_url, connect_timeout=3, options="-c statement_timeout=2500") as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        if operation == "block_ip":
            job_id, = one(db, """
                SELECT d.job_id FROM cortex_dispatches d JOIN response_actions a USING(response_action_id)
                WHERE a.proposed_action_id=%s AND a.status='started' AND d.responder_id=%s
                """, (grant["action_id"], role))
        else:
            # Restoration may use a prior policy version. Rebuild the exact
            # rollback identity from the persisted verification and obligation.
            from app.services.execution.action_rollback import _rollback_id
            candidates = db.execute("""
                SELECT a.response_action_id,v.verification_id
                FROM response_actions a JOIN action_verifications v USING(response_action_id)
                WHERE a.proposed_action_id=%s AND a.status='completed'
                """, (grant["action_id"],)).fetchall()
            ids = [_rollback_id(response_action_id=action_id, verification_id=verification_id,
                                rollback_action_type="unblock_ip") for action_id, verification_id in candidates]
            job_id, = one(db, "SELECT job_id FROM cortex_dispatches WHERE response_action_id=ANY(%s) AND responder_id=%s",
                          (ids, role))
        authorize(db, job_id, operation, grant["target"], {}, gethostname(), route, grant=grant)


def _enrolled(action, grant, *, key, runtime, store, policy, control_enabled, origin, protected):
    auth = grant["authorization"]
    payload = {name: value for name, value in grant.items() if name != "authorization"}
    metadata = {name: value for name, value in auth.items() if name != "signature"}
    signature = auth.get("signature")
    if (not isinstance(signature, str) or not hmac.compare_digest(signature, _signature(key, {
        "payload": payload, "metadata": metadata
    })) or not _valid_timestamp(auth["issued_at"], auth["expires_at"])):
        raise PermissionError("Endpoint authorization signature or expiry mismatch")
    operation = grant["operation"]
    runtime.dispatch.route(grant, origin=origin)
    if (operation not in PRIMARY_MUTATIONS or not control_enabled or grant["policy_version"] != policy.version
            or action.action_type != operation or not whitelist_entry(policy, operation) or is_blacklisted(policy, operation)
            or protected(target_type=action.target_type, target=action.target)):
        raise PermissionError("Current action policy or response controls have changed")
    decision = store.get_policy_decision(grant["decision_id"])
    approval = store.get_approval_request(grant["approval_id"])
    if (decision is None or approval is None or decision.proposed_action_id != action.proposed_action_id
            or decision.incident_id != action.incident_id or decision.outcome != "APPROVAL_REQUIRED"
            or decision.action_policy_version != policy.version or decision.decision_id != approval.policy_decision_id
            or approval.status != "APPROVED" or not approval_matches_action(approval, action)
            or approval.expires_at is None or int(approval.expires_at.timestamp()) <= int(time.time())):
        raise PermissionError("Current exact endpoint approval is unavailable")
    stored = runtime.state.read(action.proposed_action_id)
    if not stored or stored[0] != "sent":
        raise PermissionError("Endpoint dispatch is not durably reserved")
    state = stored[1]
    identity = state["identity"]
    if (any(identity[name] != grant[name] for name in identity) or state["target"] != grant["target"]
            or state["nonce"] != auth["nonce"] or state["operation"] != operation):
        raise PermissionError("Endpoint request differs from its durable dispatch")


def confirm(request, *, database_url, runtime, store, policy, enabled, lookup_origin, protected):
    if not isinstance(request, dict) or set(request) != {"grant", "challenge"}:
        raise PermissionError("Malformed current policy request")
    grant, challenge = request["grant"], request["challenge"]
    if not isinstance(grant, dict) or not isinstance(challenge, str) or not HEX.fullmatch(challenge):
        raise PermissionError("Malformed policy challenge")
    if "enforcement_id" in grant:
        identity = grant["enforcement_id"]
        if not isinstance(identity, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", identity) or identity in {".", ".."}:
            raise PermissionError("Invalid remote firewall identity")
        key = read_endpoint_signing_key(str(KEY_DIR / f"{identity}.key"))
        _firewall(key, grant, database_url)
    else:
        if runtime is None or not isinstance(grant.get("action_id"), str):
            raise PermissionError("No enrolled response authority is active")
        action = store.get_proposed_action(grant["action_id"])
        if action is None:
            raise PermissionError("No exact enrolled action exists")
        origin = lookup_origin(action)
        asset = runtime.asset(origin)
        if asset is None:
            raise PermissionError("Enrolled asset attribution unavailable")
        key = runtime.key_for(asset)
        _enrolled(action, grant, key=key, runtime=runtime, store=store, policy=policy(),
                  control_enabled=enabled(), origin=origin, protected=protected)
    body = {"challenge": challenge, "grant_sha256": hashlib.sha256(canonical(grant)).hexdigest(),
            "expires_at": int(time.time()) + 5}
    return {**body, "proof": hmac.digest(key, PROOF_DOMAIN + canonical(body), "sha256").hex()}
