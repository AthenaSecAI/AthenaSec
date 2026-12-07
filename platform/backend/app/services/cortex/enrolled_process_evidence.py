"""Bind authenticated enrolled-process receipts to an exact Wazuh investigation."""

import hmac
import re
import time

from app.services.cortex.endpoint_authorization import canonical

PROCESS_FIELDS = {
    "pid", "uid", "login_uid", "start_ticks", "executable_device", "executable_inode", "boot_id",
}
IDENTITY_FIELDS = {
    "version", "action_id", "agent_id", "asset_id", "investigation_id", "operation",
    "request_nonce", "reported_at", "status",
}
STATUS_FIELDS = {
    "observe_process": {"identity", "observed_at"},
    "kill_process": {"reversible"},
    "verify_kill_process": {"execution_receipt", "reversible"},
}


def authenticate_process_evidence(
    receipt, *, key, metadata, agent_id, asset_id, investigation_id, action_id, operation, request_nonce, now=None,
):
    """Validate exact operation and sensor binding before trusting the reported state."""
    if not isinstance(key, bytes) or len(key) < 32:
        raise PermissionError("Endpoint evidence key is unavailable")
    if (metadata.get("agent_id") != agent_id or metadata.get("normalization_conflicts")
            or not isinstance(receipt, dict) or operation not in STATUS_FIELDS):
        raise PermissionError("Evidence does not come from the enrolled Wazuh agent")
    if set(receipt) != IDENTITY_FIELDS | STATUS_FIELDS[operation] | {"signature"}:
        raise PermissionError("Unexpected process evidence fields")
    body = {name: value for name, value in receipt.items() if name != "signature"}
    signature = receipt["signature"]
    expected = hmac.digest(key, b"athenasec/endpoint-receipt/v1\x00" + canonical(body), "sha256").hex()
    if not isinstance(signature, str) or not hmac.compare_digest(expected, signature):
        raise PermissionError("Unauthenticated process evidence")
    timestamp = int(time.time()) if now is None else now
    if (type(body["version"]) is not int or body["version"] != 1
            or body["operation"] != operation or body["action_id"] != action_id
            or body["agent_id"] != agent_id or body["asset_id"] != asset_id
            or body["investigation_id"] != investigation_id or body["request_nonce"] != request_nonce
            or type(body["reported_at"]) is not int or not 0 <= timestamp - body["reported_at"] <= 120):
        raise PermissionError("Process evidence is stale or bound to another request")
    if operation == "observe_process":
        identity = body["identity"]
        if (body["status"] != "OBSERVED" or type(body["observed_at"]) is not int
                or not 0 <= body["reported_at"] - body["observed_at"] <= 120
                or not isinstance(identity, dict) or set(identity) != PROCESS_FIELDS
                or not isinstance(identity["boot_id"], str)
                or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", identity["boot_id"])
                or any(type(identity[field]) is not int or identity[field] < 0
                       for field in PROCESS_FIELDS - {"boot_id"})
                or identity["pid"] <= 1 or identity["uid"] != identity["login_uid"]):
            raise PermissionError("Invalid process identity evidence")
    elif body["reversible"] is not False:
        raise PermissionError("Process termination is irreversible")
    elif operation == "kill_process" and body["status"] != "SIGNAL_SENT_UNVERIFIED":
        raise PermissionError("Invalid process execution receipt")
    elif operation == "verify_kill_process" and (
        body["execution_receipt"] not in {"SIGNAL_SENT_UNVERIFIED", "ATTEMPT_RESERVED"}
        or body["status"] not in {"ABSENT", "EXITED", "PID_REUSED", "STILL_PRESENT", "BOOT_CHANGED"}
    ):
        raise PermissionError("Invalid independent process observation")
    return body


def issue_process_termination(
    *, store, action_id, decision_id, approval_id, enrollment, origin, published_policy, receipt, receipt_nonce,
    key, response_mode, execution_enabled, target_protection_check, now=None,
):
    """Produce a narrowly scoped grant only for exact, persisted approved evidence."""
    import hashlib
    import secrets

    from app.services.cortex.endpoint_authorization import issue_endpoint_authorization
    from app.services.policy.action_catalogue import is_blacklisted, whitelist_entry

    if set(enrollment) != {"agent_id", "asset_id", "agent_name"}:
        raise PermissionError("Trusted process enrollment is unavailable")
    agent_id = enrollment["agent_id"]
    metadata = origin.metadata
    if (origin.source != "wazuh" or metadata.get("agent_id") != agent_id
            or metadata.get("agent_name") != enrollment["agent_name"]
            or metadata.get("event_hostname", enrollment["agent_name"]) != enrollment["agent_name"]
            or metadata.get("normalization_conflicts")):
        raise PermissionError("Process authorization requires verified Wazuh asset attribution")
    action = store.get_proposed_action(action_id)
    decision = store.get_policy_decision(decision_id)
    if (action is None or action.incident_id != origin.incident_id or action.action_type != "kill_process" or action.reversible
            or action.rollback_action_type is not None or action.target_type != "other"
            or decision is None or decision.outcome != "APPROVAL_REQUIRED" or not approval_id
            or decision.action_policy_version != published_policy.version
            or whitelist_entry(published_policy, "kill_process") is None
            or is_blacklisted(published_policy, "kill_process")):
        raise PermissionError("The current published policy and exact approval must allow process termination")
    observed = authenticate_process_evidence(
        receipt, key=key, metadata=metadata, agent_id=agent_id, asset_id=enrollment["asset_id"],
        investigation_id=action.investigation_id, action_id=action_id,
        operation="observe_process", request_nonce=receipt_nonce, now=now,
    )
    if str(observed["identity"]["pid"]) != action.target:
        raise PermissionError("The approved PID differs from the trusted process evidence")
    # The verified process identity is included in the persisted action and its
    # approval fingerprint. Fresh evidence must still represent that instance.
    exact = hashlib.sha256(canonical(observed["identity"])).hexdigest()
    if (action.parameters.get("enrolled_process_identity_sha256") != exact
            or set(action.parameters) - {"enrolled_process_identity_sha256", "enrolled_locator"}):
        raise PermissionError("The approved action lacks the exact enrolled process identity")
    issue_endpoint_authorization(
        store=store, proposed_action_id=action_id, policy_decision_id=decision_id, agent_id=agent_id,
        signing_key=key, approval_id=approval_id, response_mode=response_mode, execution_enabled=execution_enabled,
        target_protection_check=target_protection_check, now=now,
        manager_local=agent_id == "000" and metadata.get("wazuh_manager_name") == enrollment["agent_name"],
    )
    issued = int(time.time()) if now is None else now
    payload = {
        "version": 2, "action_id": action_id, "agent_id": agent_id, "asset_id": enrollment["asset_id"],
        "investigation_id": action.investigation_id, "operation": "kill_process",
        "target": {"identity": observed["identity"], "observed_at": observed["observed_at"]},
    }
    grant = {"issued_at": issued, "expires_at": issued + 60, "nonce": secrets.token_hex(16)}
    signature = hmac.digest(key, canonical({"payload": payload, "metadata": grant}), "sha256").hex()
    return {**payload, "authorization": {**grant, "signature": signature}}



class EndpointReceiptRejected(PermissionError):
    """A bounded classification safe to report without receipt contents."""


def _decode_receipt_wire(raw):
    import base64
    import binascii
    import json
    import zlib

    limit = 16384
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > limit:
        raise ValueError("Receipt frame exceeds its byte bound")
    frame = json.loads(raw)
    if not isinstance(frame, dict):
        raise ValueError("Invalid receipt object")
    field = "athenasec_signed_receipt_wire"
    if field not in frame:
        return frame
    routing = {"action_id", "operation", "request_nonce", "signature"}
    if set(frame) != routing | {field} or not isinstance(frame[field], str):
        raise ValueError("Invalid opaque receipt envelope")
    try:
        compressed = base64.b64decode(frame[field], validate=True)
        inflater = zlib.decompressobj()
        signed = inflater.decompress(compressed, limit + 1)
    except (binascii.Error, zlib.error) as error:
        raise ValueError("Invalid opaque receipt encoding") from error
    if len(signed) > limit or not inflater.eof or inflater.unconsumed_tail or inflater.unused_data:
        raise ValueError("Opaque receipt decompression exceeds its exact bound")
    receipt = json.loads(signed)
    if (not isinstance(receipt, dict) or canonical(receipt) != signed
            or any(frame[key] != receipt.get(key) for key in routing)):
        raise ValueError("Opaque receipt disagrees with its indexed routing fields")
    return receipt


def _indexed_endpoint_receipts(indexer, *, agent_id, agent_name, action_id, operation, request_nonce):
    from app.services.cortex.enrolled_operation_catalogue import ROLE_BY_OPERATION

    if (not re.fullmatch(r"[0-9]{3,8}", agent_id) 
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", agent_name)
            or not re.fullmatch(r"PACT-[A-Za-z0-9-]{1,100}", action_id)
            or operation not in ROLE_BY_OPERATION or not re.fullmatch(r"[a-f0-9]{32,64}", request_nonce)):
        raise ValueError("Invalid scoped endpoint evidence query")
    from app.services.cortex.enrolled_relay import LOCAL_RECEIPT_PATH, RECEIPT_PATH
    location = LOCAL_RECEIPT_PATH if agent_id == "000" else RECEIPT_PATH
    max_candidates = 12
    query = {
        # Fetch one extra hit so a truncated set cannot appear unambiguous.
        "size": max_candidates + 1,
        "_source": ["agent.id", "agent.name", "manager.name", "location", "full_log"],
        "query": {"bool": {"filter": [
            {"term": {"agent.id": agent_id}}, {"term": {"location": location}},
            {"term": {"data.action_id": action_id}}, {"term": {"data.operation": operation}},
            {"term": {"data.request_nonce": request_nonce}}, {"range": {"timestamp": {"gte": "now-3m"}}},
        ]}},
    }
    hits = indexer.search_alerts(query)
    if not isinstance(hits, list):
        raise EndpointReceiptRejected("Endpoint receipt query returned an invalid result set")
    if len(hits) > max_candidates:
        raise EndpointReceiptRejected("Endpoint receipt query exceeded the candidate limit")
    rejected = 0
    accepted = 0
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        source = hit.get("_source")
        if not isinstance(source, dict) or source.get("location") != location:
            continue
        agent = source.get("agent")
        manager = source.get("manager")
        if agent_id == "000" and (not isinstance(manager, dict) or manager.get("name") != agent_name):
            continue
        raw = source.get("full_log")
        if (not isinstance(agent, dict) or agent.get("id") != agent_id or agent.get("name") != agent_name
                or not isinstance(raw, str) or len(raw) > 16384):
            continue
        try:
            receipt = _decode_receipt_wire(raw)
        except (TypeError, ValueError):
            rejected += 1
            continue
        accepted += 1
        yield receipt, {"agent_id": agent_id}
    if rejected and not accepted:
        raise EndpointReceiptRejected("Indexed receipt candidates have malformed, truncated or inconsistent wire data")


def collect_endpoint_receipt(
    indexer, *, agent_id, agent_name, action_id, operation, request_nonce, authenticate,
):
    """Require a unique scoped receipt that the action-specific verifier authenticates."""
    receipts = {}
    rejected = 0
    for receipt, metadata in _indexed_endpoint_receipts(
        indexer, agent_id=agent_id, agent_name=agent_name, action_id=action_id,
        operation=operation, request_nonce=request_nonce,
    ):
        try:
            verified = authenticate(receipt, metadata=metadata)
        except (TypeError, ValueError, PermissionError):
            rejected += 1
            continue
        receipts[canonical(verified)] = (receipt, metadata)
    if len(receipts) > 1:
        raise EndpointReceiptRejected("Multiple distinct authentic receipts matched the exact operation")
    if not receipts:
        if rejected:
            raise EndpointReceiptRejected("Indexed candidates failed signature, freshness or exact receipt identity verification")
        raise EndpointReceiptRejected("No indexed receipt matched the exact operation, nonce and enrolled asset")
    return next(iter(receipts.values()))


def collect_process_receipt(indexer, *, agent_id, agent_name, action_id, operation, request_nonce, context):
    """Read one exact scoped process receipt through the existing Wazuh Indexer client."""
    def authenticate(receipt, *, metadata):
        return authenticate_process_evidence(
            receipt, agent_id=agent_id, action_id=action_id, operation=operation,
            request_nonce=request_nonce, metadata=metadata, **context,
        )

    return collect_endpoint_receipt(
        indexer, agent_id=agent_id, agent_name=agent_name, action_id=action_id, operation=operation,
        request_nonce=request_nonce, authenticate=authenticate,
    )
