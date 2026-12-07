"""Coordinate enrolled endpoint evidence, approved dispatch and independent verification."""

import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.error import URLError

from requests import RequestException

from app.services.cortex.endpoint_authorization import canonical
from app.services.cortex.enrolled_action_authorization import (
    ACCOUNT_LOCK_PREFLIGHT_NOTES,
    AccountLockPreflightRejected,
    _derive_target,
    issue_enrolled_action,
)
from app.services.cortex.enrolled_endpoint_config import MANAGER_JOURNAL_PATH, OBSERVATIONS
from app.services.cortex.enrolled_action_verification import EXECUTION, verified_effect
from app.services.cortex.enrolled_dispatch import PRIMARY_MUTATIONS
from app.services.cortex.enrolled_operation_catalogue import ROLE_BY_OPERATION
from app.services.policy.action_catalogue import is_blacklisted, whitelist_entry
from app.services.cortex.enrolled_process_evidence import (
    EndpointReceiptRejected,
    authenticate_process_evidence,
    collect_endpoint_receipt,
    issue_process_termination,
)

COLLECTION = {"capture_telemetry", "get_asset_context", "get_logs"}
SUPPORTED = PRIMARY_MUTATIONS | COLLECTION
RESTORE = {
    "isolate_host": "restore_host",
    "lock_account": "unlock_account",
    "suspend_user_session": "resume_user_session",
    "quarantine_file": "restore_file",
}
TIMED = {"isolate_host", "lock_account", "suspend_user_session"}
STATUS_NOTE = {
    "blocked": "No enrolled action was dispatched.",
    "sent": "Cortex dispatch submitted. Endpoint execution is awaiting independent verification.",
    "observing": "Endpoint execution reported. An independent observation is pending.",
    "verified": "Endpoint execution was independently verified.",
    "complete": "Endpoint evidence was authenticated and recorded.",
    "restoring": "Endpoint restoration was requested. Independent verification is pending.",
    "restore_observing": "Endpoint restoration reported. An independent observation is pending.",
    "restored": "Endpoint restoration was independently verified.",
    "watchdog_observing": "The endpoint recovery window ended. Restoration is awaiting independent verification.",
    "credential_recovery": "The credential changed. The endpoint is verifying the change-required state.",
    "unknown": "The effect could not be confirmed. Review the endpoint and any outstanding recovery obligation.",
}


CONFIRMATION_FAILURE_NOTES = {
    "receipt_unverified": "No unique authentic Wazuh receipt confirmed the endpoint operation.",
    "scope_or_identity_rejected": "Endpoint verification failed its authorization or identity checks.",
    "lifecycle_data_incomplete": "Endpoint confirmation could not use the recorded lifecycle data.",
}


def _status_note(phase, payload):
    failure = payload.get("confirmation_failure")
    if phase == "blocked" and isinstance(failure, str):
        return ACCOUNT_LOCK_PREFLIGHT_NOTES.get(failure, STATUS_NOTE[phase])
    if phase == "unknown" and isinstance(failure, str):
        return CONFIRMATION_FAILURE_NOTES.get(failure, STATUS_NOTE[phase])
    return STATUS_NOTE[phase]


def _sign(payload, key):
    now = int(time.time())
    authorization = {"issued_at": now, "expires_at": now + 60, "nonce": secrets.token_hex(16)}
    signature = hmac.digest(key, canonical({"payload": payload, "metadata": authorization}), "sha256").hex()
    return {**payload, "authorization": {**authorization, "signature": signature}}


def _authentic(receipt, metadata, *, identity, operation, nonce, key):
    body = {name: value for name, value in receipt.items() if name != "signature"}
    proof = hmac.digest(key, b"athenasec/endpoint-receipt/v1\x00" + canonical(body), "sha256").hex()
    supplied = receipt.get("signature")
    if (not isinstance(supplied, str) or not hmac.compare_digest(supplied, proof)
            or type(body.get("version")) is not int or body["version"] != 1
            or any(body.get(field) != value for field, value in identity.items())
            or metadata.get("agent_id") != identity["agent_id"] or metadata.get("normalization_conflicts")
            or body.get("request_nonce") != nonce or body.get("operation") != operation
            or type(body.get("reported_at")) is not int or not 0 <= int(time.time()) - body["reported_at"] <= 120):
        raise PermissionError("Endpoint evidence did not match the exact enrolled operation")
    return body


def _locator(action, fields):
    action_type = action.action_type
    if action_type in {"isolate_host", "capture_telemetry", "get_asset_context"}:
        return {}
    if action_type == "get_logs":
        return {"unit": fields["unit"], "since": int(time.time()) - 600, "count": 20}
    if action_type == "kill_process":
        pid = fields["process"]["pid"]
        if type(pid) is not int or str(pid) != action.target:
            raise PermissionError("Process detection does not match the proposed PID")
        return {"pid": pid}
    if action_type == "quarantine_file":
        if fields["file"]["sha256"] != action.target:
            raise PermissionError("File detection does not match the requested digest")
        return {"name": fields["file"]["name"]}
    account = fields["account"]
    if account["name"] != action.target or not re.fullmatch(r"[a-f0-9]{32}", account["id"]):
        raise PermissionError("Detected account does not match the planned action")
    if action_type == "suspend_user_session":
        return {"account_id": account["id"], "session_id": fields["session"]["session_id"]}
    return {"account_id": account["id"]}


def trusted_fields(alert, asset):
    if alert.source != "wazuh" or not asset.matches(alert.metadata):
        raise PermissionError("An enrolled Wazuh alert is required")
    metadata = alert.metadata
    rules = asset.observation_rules or {}
    fields = metadata.get("enrolled_endpoint_evidence")
    if (not isinstance(fields, dict) or str(metadata.get("rule_id")) not in rules
            or metadata.get("location") != rules[str(metadata["rule_id"])]):
        return {}
    return fields


MANAGER_TARGET_DIRECTORY = "/var/lib/athenasec/endpoint/manager-local/target-observations/"
MANAGER_ACCOUNT_SOURCE = MANAGER_TARGET_DIRECTORY + "account.jsonl"


def is_manager_target_observation(alert, asset):
    if alert is None or asset is None or not asset.manager_local or not asset.matches(alert.metadata):
        return False
    location = alert.metadata.get("location")
    return (
        isinstance(location, str) and location.startswith(MANAGER_TARGET_DIRECTORY)
        and "athenasec_enrolled_target_observation" in (alert.metadata.get("rule_groups") or [])
        and alert.source == "wazuh"
        and bool(trusted_fields(alert, asset))
    )


def manager_account_observation(origin, asset, read_observations):
    """Bind a local privilege actor only to a fresh acknowledged account observation."""
    metadata = origin.metadata
    actor = metadata.get("source_user")
    groups = metadata.get("rule_groups") or []
    if (not asset.manager_local or origin.source != "wazuh" or not asset.matches(metadata)
            or read_observations is None or metadata.get("source_ip")
            or metadata.get("event_hostname") != asset.agent_name
            or metadata.get("location") not in {"journald", "/var/log/auth.log"}
            or metadata.get("decoder_name") != "sudo"
            or not {"sudo", "privilege_escalation"}.intersection(groups)
            or not isinstance(actor, str) or not re.fullmatch(r"athenasec-enrolled-[a-z0-9_-]{1,12}", actor)):
        return None
    try:
        event_time = datetime.fromisoformat(metadata.get("timestamp") or "")
    except (TypeError, ValueError):
        return None
    if event_time.tzinfo is None or not timedelta(0) <= datetime.now(timezone.utc) - event_time <= timedelta(minutes=10):
        return None
    rules = [rule for rule, path in (asset.observation_rules or {}).items() if path == MANAGER_ACCOUNT_SOURCE]
    if len(rules) != 1 or ROLE_BY_OPERATION["observe_account"] not in asset.roles:
        return None
    from app.tools.wazuh_alert_parser import parse_wazuh_alert

    earliest = event_time - timedelta(minutes=10)
    rows = read_observations(asset, rules[0], MANAGER_ACCOUNT_SOURCE, actor, earliest)
    selected = {}
    for received in rows:
        try:
            raw = json.loads(received.get("full_log") or "")
            alert = parse_wazuh_alert(received)
            observed = datetime.fromisoformat(alert.metadata.get("timestamp") or "")
        except (TypeError, ValueError):
            continue
        if (not is_manager_target_observation(alert, asset) or not isinstance(raw, dict)
                or raw.get("athenasec_observation") != "manager-target-v1"
                or not re.fullmatch(r"[a-f0-9]{32}", str(raw.get("observation_id") or ""))
                or (received.get("data") or {}).get("observation_id") != raw["observation_id"]):
            continue
        if observed.tzinfo is None or not earliest <= observed <= event_time:
            continue
        fields = trusted_fields(alert, asset)
        account = fields.get("account")
        if (set(fields) == {"account"} and isinstance(account, dict)
                and account.get("name") == actor and isinstance(account.get("id"), str)
                and re.fullmatch(r"[a-f0-9]{32}", account["id"])):
            selected.setdefault(account["id"], (alert.alert_id, account))
    if len(selected) == 1:
        return next(iter(selected.values()))
    return None


class EnrolledJournalUnavailable(RuntimeError):
    """The trusted journal source could not be read."""


def enrolled_journal_scope(indexer, asset):
    """Select only a current, unambiguous journal observation for this Manager 000."""
    from app.tools.wazuh_alert_parser import parse_wazuh_alert

    approved = sorted(rule for rule, location in (asset.observation_rules or {}).items()
                      if location == MANAGER_JOURNAL_PATH)
    if not asset.manager_local or not approved:
        raise PermissionError("No approved journal observation source for this asset")
    try:
        hits = indexer.search_alerts({"size": 12, "query": {"bool": {"filter": [
            {"term": {"agent.id": asset.agent_id}}, {"term": {"agent.name": asset.agent_name}},
            {"term": {"manager.name": asset.agent_name}}, {"term": {"location": MANAGER_JOURNAL_PATH}},
            {"terms": {"rule.id": approved}}, {"range": {"timestamp": {"gte": "now-10m"}}},
        ]}}})
    except (OSError, ValueError, RuntimeError) as exc:
        raise EnrolledJournalUnavailable("Trusted journal observations could not be read") from exc
    units = set()
    for hit in hits:
        alert = parse_wazuh_alert(hit)
        if (not asset.matches(alert.metadata)
                or alert.metadata.get("location") != MANAGER_JOURNAL_PATH
                or "athenasec_enrolled_endpoint_receipt" not in (alert.metadata.get("rule_groups") or [])):
            continue
        unit = trusted_fields(alert, asset).get("unit")
        if isinstance(unit, str) and re.fullmatch(r"[A-Za-z0-9_.@-]{1,120}\.service", unit):
            units.add(unit)
    if len(units) != 1:
        raise PermissionError("A single current scoped journal unit is required")
    return {"unit": units.pop()}


class EnrolledRuntime:
    def __init__(self, *, dispatch, state, indexer, key_for, lookup_origin, audit, sleep=time.sleep, commissioning=False):
        self.dispatch = dispatch
        self.state = state
        self.indexer = indexer
        self.key_for = key_for
        self.lookup_origin = lookup_origin
        self.audit = audit
        self.sleep = sleep
        self.commissioning = commissioning

    def asset(self, origin):
        if origin is None or origin.source != "wazuh":
            return None
        asset = self.dispatch.configuration.endpoints.get(origin.metadata.get("agent_id"))
        return asset if asset is not None and asset.matches(origin.metadata) else None

    def manager_proposal_targets(self, origin, policy, *, protected, account_observation=None):
        """Expose only evidence-backed targets on assigned, approval-only Manager routes."""
        asset = self.asset(origin)
        if self.commissioning or asset is None or not asset.manager_local:
            return {}

        fields = trusted_fields(origin, asset)
        account = fields.get("account")
        process = fields.get("process")
        file = fields.get("file")
        username = account.get("name") if isinstance(account, dict) else None
        pid = process.get("pid") if isinstance(process, dict) else None
        digest = file.get("sha256") if isinstance(file, dict) else None
        username = username if isinstance(username, str) and re.fullmatch(r"athenasec-enrolled-[a-z0-9_-]{1,12}", username) else None
        pid = str(pid) if type(pid) is int and 1 < pid <= 999999999 else None
        digest = digest if isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest) else None
        candidates = {
            "kill_process": ("other", pid),
            "lock_account": ("account", username or (
                account_observation[1]["name"] if account_observation else None
            )),
            "reset_password": ("account", username),
            "suspend_user_session": ("account", username),
            "quarantine_file": ("other", digest),
        }
        targets = {}
        for operation, (target_type, target) in candidates.items():
            rule = whitelist_entry(policy, operation)
            if (target is None or ROLE_BY_OPERATION[operation] not in asset.roles
                    or rule is None or rule.mode != "approval" or is_blacklisted(policy, operation)
                    or protected(target_type=target_type, target=target)):
                continue
            operation_fields = fields
            if operation == "lock_account" and not username and account_observation:
                operation_fields = {"account": account_observation[1]}
            try:
                locator = _locator(SimpleNamespace(action_type=operation, target=target), operation_fields)
            except (KeyError, TypeError, ValueError, PermissionError):
                continue
            if operation == "suspend_user_session" and not (
                isinstance(locator["session_id"], str) and re.fullmatch(r"[A-Za-z0-9]{1,40}", locator["session_id"])
            ):
                continue
            targets[operation] = target
        return targets

    @staticmethod
    def identity(action, asset):
        return {"action_id": action.proposed_action_id, "investigation_id": action.investigation_id,
                "agent_id": asset.agent_id, "asset_id": asset.asset_id}

    def _receipt(self, identity, name, operation, nonce, key):
        return collect_endpoint_receipt(
            self.indexer, agent_id=identity["agent_id"], agent_name=name, action_id=identity["action_id"],
            operation=operation, request_nonce=nonce,
            authenticate=lambda receipt, metadata: _authentic(receipt, metadata, identity=identity,
                                                              operation=operation, nonce=nonce, key=key),
        )[0]

    def _observation(self, action, asset, origin, locator):
        operation = OBSERVATIONS[action.action_type]
        key = self.key_for(asset)
        identity = self.identity(action, asset)
        grant = _sign({"version": 2, **identity, "operation": operation, "target": locator}, key)
        self.dispatch.dispatch_observation(document=grant, origin=origin)
        nonce = grant["authorization"]["nonce"]
        # Read-only observation receipts can take several seconds
        # to become available in the Wazuh Indexer.
        import logging

        logger = logging.getLogger(__name__)

        for attempt in range(21):
            try:
                return self._receipt(identity, asset.agent_name, operation, nonce, key), nonce
            except PermissionError as exc:
                if attempt == 20:
                    logger.warning(
                        "Enrolled observation receipt rejected: action=%s operation=%s category=%s",
                        identity["action_id"],
                        operation,
                        str(exc),
                    )
                    raise

                self.sleep(1)

    def bind_proposal(self, action, origin, policy, *, account_observation=None):
        """Bind endpoint-origin evidence before the policy creates its approval fingerprint."""
        asset = self.asset(origin)
        if asset is None or action.action_type not in SUPPORTED:
            return
        if self.commissioning and action.action_type not in COLLECTION:
            raise PermissionError("Enrolled Cortex is commissioning read-only action routes")
        fields = trusted_fields(origin, asset)
        if action.action_type == "lock_account" and not fields.get("account") and account_observation:
            observation_alert_id, account = account_observation
            fields = {"account": account}
            action.parameters["enrolled_observation_alert_id"] = observation_alert_id
        if action.action_type == "get_logs" and not fields.get("unit"):
            fields = enrolled_journal_scope(self.indexer, asset)
        locator = _locator(action, fields)
        if action.action_type in COLLECTION:
            if action.target not in {asset.asset_id, asset.agent_name}:
                raise PermissionError("Collection target is outside the enrolled asset")
            action.parameters["enrolled_collection"] = locator
            return
        observed, _ = self._observation(action, asset, origin, locator)
        operation = action.action_type
        if observed.get("status") != "OBSERVED":
            raise PermissionError("Endpoint did not return trusted target evidence")
        if operation == "kill_process":
            if observed.get("identity") != fields["process"]:
                raise PermissionError("Detected process identity changed before action planning")
            action.parameters["enrolled_process_identity_sha256"] = hashlib.sha256(
                canonical(observed["identity"])
            ).hexdigest()
        else:
            if operation == "suspend_user_session" and observed.get("identity") != fields["session"]:
                raise PermissionError("Detected session identity differs from current scope")
            target = _derive_target(action, observed, asdict(asset), policy)
            action.parameters["enrolled_target_sha256"] = hashlib.sha256(
                canonical({"operation": operation, "asset_id": asset.asset_id, "target": target})
            ).hexdigest()
        action.parameters["enrolled_locator"] = locator
        if operation == "quarantine_file":
            action.reversible = True
            action.rollback_action_type = "restore_file"

    def submit(self, *, action, decision, policy, approval_id, control, enabled, response_store, origin, protected, current_policy=None, current_control=None):
        asset = self.asset(origin)
        if asset is None or not enabled or control.response_mode not in {"SUPERVISED", "AUTONOMOUS"}:
            raise PermissionError("Endpoint execution is disabled or asset attribution is unavailable")
        operation = action.action_type
        if self.commissioning and operation not in COLLECTION:
            raise PermissionError("Mutations are disabled during enrolled Cortex commissioning")
        key = self.key_for(asset)
        identity = self.identity(action, asset)
        if operation in COLLECTION:
            locator = action.parameters.get("enrolled_collection")
            if (
                decision.outcome != "AUTO_ALLOWED" or decision.proposed_action_id != action.proposed_action_id
                or decision.incident_id != action.incident_id or origin.incident_id != action.incident_id
                or decision.action_policy_version != policy.version
                or action.target_type != "endpoint" or action.target not in {asset.asset_id, asset.agent_name}
                or protected(target_type=action.target_type, target=action.target)
                or not isinstance(locator, dict)
            ):
                raise PermissionError("Collection has no active published authorization")
            if current_policy is not None and current_policy().version != policy.version:
                raise PermissionError("Published policy changed before endpoint collection")
            if current_control is not None and current_control() != (True, control.response_mode):
                raise PermissionError("Response controls changed before endpoint collection")
            grant = _sign({"version": 2, **identity, "operation": operation, "target": locator}, key)
        else:
            observed, nonce = self._observation(action, asset, origin, action.parameters["enrolled_locator"])
            if current_policy is not None and current_policy().version != policy.version:
                raise PermissionError("Published policy changed during endpoint evidence collection")
            if current_control is not None:
                still_enabled, still_mode = current_control()
                if not still_enabled or still_mode != control.response_mode:
                    raise PermissionError("Response controls changed during endpoint evidence collection")
            enroll = {name: getattr(asset, name) for name in ("agent_id", "agent_name", "asset_id")}
            common = dict(store=response_store, action_id=action.proposed_action_id, decision_id=decision.decision_id,
                          approval_id=approval_id, enrollment=enroll, origin=origin, key=key,
                          response_mode=control.response_mode, execution_enabled=enabled, target_protection_check=protected)
            if operation == "kill_process":
                grant = issue_process_termination(**common, published_policy=policy, receipt=observed, receipt_nonce=nonce)
            else:
                try:
                    grant = issue_enrolled_action(
                        **common, policy=policy, observation=observed, observation_nonce=nonce,
                    )
                except AccountLockPreflightRejected as exc:
                    if self.state.create(action, "blocked", {
                        "identity": identity, "operation": operation, "confirmation_failure": exc.reason,
                    }):
                        self.audit(action, "blocked", {"reason": str(exc)})
                        raise
                    existing = self.state.read(action.proposed_action_id)
                    if existing and existing[0] == "blocked":
                        raise
                    return
        if operation not in COLLECTION:
            signed = {name: value for name, value in grant.items() if name != "authorization"}
            grant = _sign({**signed, "policy_version": policy.version, "decision_id": decision.decision_id,
                           "approval_id": approval_id}, key)
        state = {"identity": identity, "operation": operation, "target": grant["target"], "name": asset.agent_name,
                 "nonce": grant["authorization"]["nonce"], "issued": grant["authorization"]["issued_at"]}
        if operation in TIMED:
            state["deadline"] = state["issued"] + int(grant["target"]["duration_minutes"]) * 60 + 75
        if not self.state.create(action, "sent", state):
            return
        if operation in COLLECTION:
            dispatched = self.dispatch.dispatch_observation(document=grant, origin=origin)
            job = dispatched["cortex_job_id"]
        else:
            dispatched = self.dispatch.submit(document=grant, action=action, decision=decision,
                                             approval_id=approval_id, origin=origin)
            job = dispatched.cortex_job_id
        self.state.move(action.proposed_action_id, "sent", "sent", cortex_job_id=job)
        self.audit(action, "sent", {"cortex_job_id": job})

    @staticmethod
    def _verification(operation, target):
        if operation == "kill_process":
            return "verify_kill_process", {"identity": target["identity"]}
        if operation in {"isolate_host", "restore_host"}:
            return EXECUTION[operation][1], {}
        result = {key: value for key, value in target.items() if key not in {"duration_minutes", "observed_at"}}
        return EXECUTION[operation][1], result

    def reconcile(self, response_store):
        transient_failures = 0
        for action_id, phase, data in self.state.pending():
            action = response_store.get_proposed_action(action_id)
            if action is None:
                continue
            try:
                self._advance(action, phase, data)
            except (RequestException, URLError, TimeoutError):
                # A failed dependency check is not evidence of a missing receipt.
                transient_failures += 1
                continue
            except (KeyError, PermissionError) as exc:
                age = int(time.time()) - data["issued"]
                if 60 < age < 100 and phase in {"observing", "restore_observing", "watchdog_observing"}:
                    self._retry_verification(action, phase, data)
                    continue
                if phase == "verified" or age < 100:
                    continue
                if phase == "sent" and data["operation"] == "reset_password":
                    self._resume_credential(action, data)
                    continue
                if isinstance(exc, EndpointReceiptRejected):
                    failure = "receipt_unverified"
                elif isinstance(exc, PermissionError):
                    failure = "scope_or_identity_rejected"
                else:
                    failure = "lifecycle_data_incomplete"
                self._change(action, phase, "unknown", {"confirmation_failure": failure})
        return transient_failures

    def _retry_verification(self, action, phase, data):
        """Recover one lost read-only verification dispatch after its grant expires."""
        if data.get("verify_retried") or not isinstance(data.get("verify_nonce"), str):
            return
        origin = self.lookup_origin(action)
        asset = self.asset(origin)
        if asset is None or data["identity"] != self.identity(action, asset):
            return
        operation = data["operation"]
        if phase == "watchdog_observing":
            operation = RESTORE[operation]
        verify, target = self._verification(operation, data["target"])
        if verify != data.get("verify_operation"):
            return
        grant = _sign({
            "version": 2, **data["identity"], "operation": verify, "target": target,
        }, self.key_for(asset))
        self.dispatch.route(grant, origin=origin)
        authorization = grant["authorization"]
        if self.state.retry_verification(
            action.proposed_action_id, phase, data["verify_nonce"],
            nonce=authorization["nonce"], issued=authorization["issued_at"],
        ):
            self.dispatch.dispatch_observation(document=grant, origin=origin)

    def _change(self, action, previous, phase, data, *, verification_nonce=None):
        if verification_nonce is not None:
            changed = self.state.move(action.proposed_action_id, previous, phase,
                                      expected_verify_nonce=verification_nonce, **data)
        else:
            changed = self.state.move(action.proposed_action_id, previous, phase, **data)
        if changed:
            self.audit(action, phase, data.get("result", {}))
            return True
        return False

    def _advance(self, action, phase, data):
        origin = self.lookup_origin(action)
        asset = self.asset(origin)
        identity = data["identity"]
        if asset is None or identity != self.identity(action, asset):
            raise PermissionError("Original endpoint attribution unavailable")
        key = self.key_for(asset)
        operation, target = data["operation"], data["target"]
        if phase == "verified" and operation in TIMED:
            restore = RESTORE[operation]
            verify, verify_target = self._verification(restore, target)
            grant = _sign({"version": 2, **identity, "operation": verify, "target": verify_target}, key)
            self.dispatch.route(grant, origin=origin)
            if self._change(action, phase, "watchdog_observing", {
                "verify_operation": verify, "verify_nonce": grant["authorization"]["nonce"],
                "verify_retried": False, "issued": grant["authorization"]["issued_at"],
            }):
                self.dispatch.dispatch_observation(document=grant, origin=origin)
            return
        if phase == "watchdog_observing":
            receipt = self._receipt(identity, data["name"], data["verify_operation"], data["verify_nonce"], key)
            expected = EXECUTION[RESTORE[operation]][2]
            if receipt["status"] != expected and not (operation == "suspend_user_session" and receipt["status"] == "SESSION_ENDED"):
                raise PermissionError("Watchdog restoration is not verified")
            self._change(action, phase, "restored", {"result": {"observed_state": receipt["status"],
                         "evidence_sha256": hashlib.sha256(canonical(receipt)).hexdigest(), "reversible": True},
                         "restoration_method": "automatic"},
                         verification_nonce=data["verify_nonce"])
            return
        if phase in {"sent", "restoring", "credential_recovery"}:
            if operation in COLLECTION:
                job_id = data.get("cortex_job_id")
                if not isinstance(job_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", job_id):
                    # The dispatching worker may still be validating the exact
                    # Cortex acknowledgement. Keep the row pending until then.
                    raise PermissionError("Collection dispatch acknowledgement is pending")
            receipt = self._receipt(identity, data["name"], operation, data["nonce"], key)
            if operation in COLLECTION:
                if receipt.get("status") != "OBSERVED" or not isinstance(receipt.get("evidence"), (dict, list)):
                    raise PermissionError("Endpoint did not return verified collection evidence")
                self._change(action, phase, "complete", {"result": receipt["evidence"],
                             "receipt_sha256": hashlib.sha256(canonical(receipt)).hexdigest()})
                return
            next_phase = "restore_observing" if phase == "restoring" else "observing"
            verify, verify_target = self._verification(operation, target)
            grant = _sign({"version": 2, **identity, "operation": verify, "target": verify_target}, key)
            if self._change(action, phase, next_phase, {"execution": receipt, "verify_operation": verify,
                                                       "verify_nonce": grant["authorization"]["nonce"],
                                                       "verify_retried": False,
                                                       "issued": grant["authorization"]["issued_at"]}):
                self.dispatch.dispatch_observation(document=grant, origin=origin)
            return
        if phase not in {"observing", "restore_observing"}:
            return
        receipt = self._receipt(identity, data["name"], data["verify_operation"], data["verify_nonce"], key)
        kwargs = dict(identity=identity, execution=data["execution"], observation=receipt,
                      execution_sensor={"agent_id": asset.agent_id}, observation_sensor={"agent_id": asset.agent_id},
                      execution_nonce=data["nonce"], observation_nonce=data["verify_nonce"], key=key)
        if operation == "kill_process":
            self._verify_process(**kwargs)
            result = {"operation": operation, "observed_state": receipt["status"],
                      "reversible": False, "evidence_sha256": hashlib.sha256(canonical(receipt)).hexdigest()}
        else:
            result = verified_effect(operation=operation, **kwargs)
        self._change(action, phase, "verified" if phase == "observing" else "restored", {"result": result},
                     verification_nonce=data["verify_nonce"])

    @staticmethod
    def _verify_process(*, identity, execution, observation, execution_sensor, observation_sensor,
                        execution_nonce, observation_nonce, key):
        first = authenticate_process_evidence(execution, **identity, metadata=execution_sensor,
                                              operation="kill_process", request_nonce=execution_nonce, key=key)
        after = authenticate_process_evidence(observation, **identity, metadata=observation_sensor,
                                              operation="verify_kill_process", request_nonce=observation_nonce, key=key)
        if (after["reported_at"] < first["reported_at"] or after["execution_receipt"] != first["status"]
                or after["status"] not in {"ABSENT", "EXITED", "PID_REUSED"}):
            raise PermissionError("Independent observation has not verified process termination")

    def _resume_credential(self, action, data):
        origin = self.lookup_origin(action)
        asset = self.asset(origin)
        if asset is None or data["identity"] != self.identity(action, asset):
            return
        operation = "finish_password_reset"
        grant = _sign({"version": 2, **data["identity"], "operation": operation,
                       "target": data["target"]}, self.key_for(asset))
        self.dispatch.route(grant, origin=origin)
        if self._change(action, "sent", "credential_recovery", {
            "operation": operation, "issued": grant["authorization"]["issued_at"],
            "nonce": grant["authorization"]["nonce"],
        }):
            self.dispatch.transport.dispatch_enrolled_operation(document=grant)

    @staticmethod
    def report_status(row, *, action_id, investigation_id):
        """Summarize persisted evidence without exposing endpoint payloads or grants."""
        if row is None:
            return None
        phase, payload = row
        if not isinstance(payload, dict):
            return None
        identity = payload.get("identity")
        if (phase not in STATUS_NOTE or not isinstance(identity, dict)
                or identity.get("action_id") != action_id
                or identity.get("investigation_id") != investigation_id):
            return None

        summary = {"status": phase, "note": _status_note(phase, payload)}
        job = payload.get("cortex_job_id")
        if isinstance(job, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", job):
            summary["initial_cortex_job_id"] = job
        if phase == "complete":
            digest = payload.get("receipt_sha256")
        elif phase in {"verified", "restored"}:
            result = payload.get("result")
            digest = result.get("evidence_sha256") if isinstance(result, dict) else None
        else:
            digest = None
        if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
            summary["evidence_sha256"] = digest
        return summary

    def status(self, action):
        return self.status_from_row(action, self.state.read(action.proposed_action_id))

    @staticmethod
    def status_from_row(action, row):
        if row is None:
            return None
        phase, payload = row
        if payload.get("identity", {}).get("investigation_id") != action.investigation_id:
            raise PermissionError("Stored endpoint lifecycle has a different investigation")
        return {
            "status": phase,
            "note": _status_note(phase, payload),
            "result": payload.get("result") if phase in {"verified", "complete", "restored"} else None,
            "can_restore": action.action_type in RESTORE and phase in {
                "sent", "observing", "verified", "unknown", "watchdog_observing"
            },
        }

    def restore(self, action):
        status = self.status(action)
        if status is None or not status["can_restore"]:
            raise PermissionError("No matching endpoint restoration obligation")
        phase, data = self.state.read(action.proposed_action_id)
        if phase != status["status"]:
            raise PermissionError("Endpoint work moved to another lifecycle state")
        origin = self.lookup_origin(action)
        asset = self.asset(origin)
        identity = data["identity"]
        if asset is None or identity != self.identity(action, asset):
            raise PermissionError("Original endpoint attribution is unavailable")
        operation = RESTORE[action.action_type]
        _, target = self._verification(operation, data["target"])
        grant = _sign({"version": 2, **identity, "operation": operation, "target": target}, self.key_for(asset))
        self.dispatch.route(grant, origin=origin)
        details = {"operation": operation, "target": target, "nonce": grant["authorization"]["nonce"],
                   "issued": grant["authorization"]["issued_at"], "restoration_method": "manual"}
        if not self._change(action, phase, "restoring", details):
            raise PermissionError("Another operation changed this restoration obligation")
        self.dispatch.transport.dispatch_enrolled_operation(document=grant)


def enrolled_runtime_mode(environment):
    enabled = environment.get("ATHENASEC_ENROLLED_CORTEX_ENABLED", "false")
    commissioning = environment.get("ATHENASEC_ENROLLED_CORTEX_COMMISSIONING", "false")
    if enabled not in {"true", "false"} or commissioning not in {"true", "false"}:
        raise ValueError("Enrolled Cortex runtime flags require true or false")
    if enabled == commissioning == "true":
        raise ValueError("Enrolled Cortex cannot be enabled and commissioning at the same time")
    if commissioning == "true":
        return "commissioning"
    return "enabled" if enabled == "true" else "inactive"


def from_environment(*, database_url, lookup_origin, audit):
    import os
    from pathlib import Path

    from app.services.cortex.endpoint_authorized_dispatch import read_endpoint_signing_key
    from app.services.cortex.endpoint_cortex_transport import EndpointCortexTransport
    from app.services.cortex.endpoint_postgres_journal import PostgresEndpointDispatchJournal
    from app.services.cortex.enrolled_dispatch import EnrolledEndpointDispatch
    from app.services.cortex.enrolled_endpoint_config import load_enrolled_configuration
    from app.services.cortex.enrolled_runtime_store import EnrolledRuntimeStore
    from app.tools.evidence_provider import create_wazuh_indexer

    mode = enrolled_runtime_mode(os.environ)
    if mode == "inactive":
        return None
    if not database_url:
        raise ValueError("Enrolled endpoint lifecycle requires PostgreSQL")
    from app.services.cortex.enrolled_relay import EnrolledRelay, RelayJournal, checked_https, relay_issuer

    configuration = load_enrolled_configuration()
    relay_url = checked_https(os.environ["ATHENASEC_ENROLLED_RELAY_URL"], "/api/v1/enforcement/relay")
    ca = Path(os.environ["ATHENASEC_ENROLLED_RELAY_CA"])
    info = ca.lstat()
    if not ca.is_absolute() or ca.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 16384:
        raise PermissionError("Untrusted enrolled relay public CA")
    relay_ca = ca.read_text(encoding="ascii")
    if not re.fullmatch(r"\s*(?:-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+"
                        r"-----END CERTIFICATE-----\s*)+", relay_ca):
        raise PermissionError("Cortex jobs accept only public certificate PEM data")
    key_dir = Path("/etc/athenasec/secrets/endpoint/enrolled")
    for asset in configuration.endpoints.values():
        try:
            read_endpoint_signing_key(str(key_dir / f"{asset.agent_id}.key"))
        except OSError as error:
            raise PermissionError("backend signing-key access") from error

    def key_for(asset):
        return read_endpoint_signing_key(str(key_dir / f"{asset.agent_id}.key"))

    state = EnrolledRuntimeStore(database_url)
    state.check()
    journal = PostgresEndpointDispatchJournal(database_url, initialize=False)
    journal.check()
    relay_journal = RelayJournal(database_url)
    relay_journal.check()
    issuer = relay_issuer()
    if issuer is None and any(not asset.manager_local for asset in configuration.endpoints.values()):
        raise PermissionError("An approved scoped Wazuh relay identity is required")
    transport = EndpointCortexTransport(base_url=os.environ["CORTEX_URL"], api_key=os.environ["CORTEX_API_KEY"],
                                       responder_ids={}, enrolled_action_roles=configuration.responders,
                                       relay_url=relay_url, relay_ca=relay_ca, reserve_relay=relay_journal.reserve,
                                       polls=40, interval=0.5)
    runtime = EnrolledRuntime(dispatch=EnrolledEndpointDispatch(transport=transport, journal=journal,
                                                             configuration=configuration),
                           state=state, indexer=create_wazuh_indexer(), key_for=key_for,
                           lookup_origin=lookup_origin, audit=audit, commissioning=mode == "commissioning")
    runtime.relay = EnrolledRelay(journal=relay_journal, configuration=configuration, key_for=key_for, issuer=issuer,
                                commissioning=runtime.commissioning)
    return runtime
