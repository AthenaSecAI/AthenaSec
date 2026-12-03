"""Temporary account lock on a monitored Linux host through the Wazuh manager API.

No Cortex. The backend signs a command (docs/account-lock-contract.md), sends it with
PUT /active-response to the one agent that raised the incident's alerts, and reads the
host's result back from the Wazuh indexer.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from app.schemas import (
    ActionExecutionResultRecord,
    ProposedActionRecord,
)
from app.services.cortex.endpoint_authorized_dispatch import (
    read_endpoint_signing_key,
)
from app.services.execution.action_verification import (
    StructuredVerificationObservation,
)
from app.services.execution.structured_execution import (
    StructuredExecutorResult,
    _action_result_id,
)
from app.services.http_tls import tls_verify
from app.services.risk.action_risk_engine import _action_risk_id


WAZUH_COMMAND = "!athenasec-account-lock.py"
DOCUMENT_LIFETIME_SECONDS = 120
MAX_LOCK_MINUTES = 60
PRIVILEGED_LOCKS_PER_AGENT_PER_HOUR = 1
DEFAULT_FLEET_MAX_PER_HOUR = 3
_AGENT_ID = re.compile(r"[0-9]{3,8}")
_ACCOUNT = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?", re.IGNORECASE)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()


def sign_envelope(document: dict[str, Any], key: bytes) -> str:
    signature = hmac.new(key, canonical(document), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(
        canonical({"document": document, "signature": signature})
    ).decode("ascii")


def resolve_agent_id(alert_store, incident_id: str) -> str:
    """The one Wazuh agent behind the incident's alerts. Anything else fails closed."""

    agent_ids = {
        alert.metadata.get("agent_id")
        for alert in alert_store.list_incident_alerts(incident_id)
    }

    if len(agent_ids) != 1:
        raise PermissionError(
            "The incident's alerts do not name exactly one Wazuh agent."
        )

    (agent_id,) = agent_ids

    if (
        not isinstance(agent_id, str)
        or not _AGENT_ID.fullmatch(agent_id)
        or agent_id == "000"
    ):
        raise PermissionError(
            "The incident's Wazuh agent id is not a lockable agent."
        )

    return agent_id


def _validate_lock(proposed_action: ProposedActionRecord) -> int:
    duration = proposed_action.parameters.get("duration_minutes")

    if (
        proposed_action.action_type != "lock_account"
        or proposed_action.target_type != "account"
        or not _ACCOUNT.fullmatch(proposed_action.target)
        or set(proposed_action.parameters) != {"duration_minutes"}
        or type(duration) is not int
        or not 1 <= duration <= MAX_LOCK_MINUTES
        or not proposed_action.reversible
        or proposed_action.rollback_action_type != "unlock_account"
        or proposed_action.rollback_parameters != {}
    ):
        raise ValueError("lock_account contract is invalid.")

    return duration


class WazuhApiClient:
    def __init__(
        self,
        *,
        base_url: str,
        user: str,
        password: str,
        verify: Any = True,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ):
        parsed = urlsplit(base_url)
        if (
            parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password
            or parsed.query or parsed.fragment
        ):
            raise ValueError("WAZUH_API_URL must be a clean https URL.")

        self.base_url = base_url.rstrip("/")
        self._user = user
        self._password = password
        self._verify = verify
        self._timeout = timeout
        self._transport = transport

    def run_active_response(self, agent_id: str, argument: str) -> dict[str, Any]:
        with httpx.Client(
            verify=self._verify,
            timeout=self._timeout,
            transport=self._transport,
        ) as client:
            login = client.post(
                f"{self.base_url}/security/user/authenticate",
                auth=(self._user, self._password),
            )
            login.raise_for_status()
            token = (login.json().get("data") or {}).get("token")
            if not isinstance(token, str) or not token:
                raise RuntimeError("Wazuh API authentication returned no token.")

            response = client.put(
                f"{self.base_url}/active-response",
                params={"agents_list": agent_id},
                headers={"Authorization": f"Bearer {token}"},
                json={"command": WAZUH_COMMAND, "arguments": [argument]},
            )
            response.raise_for_status()
            payload = response.json()

        if (
            not isinstance(payload, dict)
            or payload.get("error") != 0
            or (payload.get("data") or {}).get("total_affected_items") != 1
        ):
            raise RuntimeError(
                "Wazuh did not deliver the account-lock command to exactly one agent."
            )

        return payload


class _AccountLockSender:
    def __init__(
        self,
        *,
        client: WazuhApiClient,
        key_file: str,
        response_store,
        clock: Callable[[], datetime] = _utc_now,
    ):
        self.client = client
        self.key_file = key_file
        self.response_store = response_store
        self.clock = clock

    def _privileged(self, proposed_action: ProposedActionRecord) -> bool:
        action_risk = self.response_store.get_action_risk(
            _action_risk_id(proposed_action.proposed_action_id)
        )
        if action_risk is None:
            raise PermissionError("The account lock has no persisted action-risk assessment.")
        return action_risk.privileged_target

    def _send(
        self,
        *,
        proposed_action: ProposedActionRecord,
        op: str,
        agent_id: str,
        duration_minutes: int,
        privileged: bool,
    ) -> StructuredExecutorResult:
        issued_at = int(self.clock().timestamp())
        document = {
            "version": 1,
            "action_id": proposed_action.proposed_action_id,
            "op": op,
            "agent_id": agent_id,
            "account": proposed_action.target,
            "duration_minutes": duration_minutes,
            "privileged": privileged,
            "issued_at": issued_at,
            "expires_at": issued_at + DOCUMENT_LIFETIME_SECONDS,
            "nonce": secrets.token_hex(16),
        }
        payload = self.client.run_active_response(
            agent_id,
            sign_envelope(document, read_endpoint_signing_key(self.key_file)),
        )
        return StructuredExecutorResult(
            message=(
                f"Wazuh delivered the signed {op} command for "
                f"{proposed_action.target} to agent {agent_id}."
            ),
            details={
                "action_type": (
                    "lock_account" if op == "lock" else "unlock_account"
                ),
                "target_type": proposed_action.target_type,
                "target": proposed_action.target,
                "parameters": (
                    {"duration_minutes": duration_minutes} if op == "lock" else {}
                ),
                "agent_id": agent_id,
                "privileged": privileged,
                "executor": "wazuh",
                "wazuh_result": payload.get("data"),
            },
        )


class WazuhAccountLockExecutor(_AccountLockSender):
    name = "wazuh"

    def __init__(
        self,
        *,
        alert_store,
        fleet_max_per_hour: int = DEFAULT_FLEET_MAX_PER_HOUR,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.alert_store = alert_store
        self.fleet_max_per_hour = fleet_max_per_hour

    def _check_rate_limits(
        self,
        proposed_action: ProposedActionRecord,
        agent_id: str,
        privileged: bool,
    ) -> None:
        since = self.clock() - timedelta(hours=1)
        recent = []

        for record in self.response_store.list_response_actions():
            if (
                record.proposed_action_id == proposed_action.proposed_action_id
                or record.status not in {"started", "completed"}
                or record.created_at < since
            ):
                continue
            prior = self.response_store.get_proposed_action(record.proposed_action_id)
            if prior is None or prior.action_type == "lock_account":
                recent.append((record, prior))

        if len(recent) >= self.fleet_max_per_hour:
            raise PermissionError(
                "The fleet-wide hourly account-lock limit has been reached."
            )

        if not privileged:
            return

        same_agent = 0
        for record, prior in recent:
            result = self.response_store.get_action_result(
                _action_result_id(record.response_action_id)
            )
            prior_agent = result.details.get("agent_id") if result is not None else None
            if prior is None or (
                prior_agent in {agent_id, None} and self._privileged(prior)
            ):
                same_agent += 1

        if same_agent >= PRIVILEGED_LOCKS_PER_AGENT_PER_HOUR:
            raise PermissionError(
                "A privileged account was already locked on this agent within the hour."
            )

    def execute(self, proposed_action: ProposedActionRecord) -> StructuredExecutorResult:
        duration = _validate_lock(proposed_action)
        agent_id = resolve_agent_id(self.alert_store, proposed_action.incident_id)
        privileged = self._privileged(proposed_action)
        self._check_rate_limits(proposed_action, agent_id, privileged)
        return self._send(
            proposed_action=proposed_action,
            op="lock",
            agent_id=agent_id,
            duration_minutes=duration,
            privileged=privileged,
        )


class WazuhAccountUnlockExecutor(_AccountLockSender):
    """Unlocks on the agent the lock was delivered to, read from its execution result."""

    def rollback(self, proposed_action: ProposedActionRecord) -> StructuredExecutorResult:
        _validate_lock(proposed_action)

        agent_ids = set()
        for record in self.response_store.list_response_actions():
            if (
                record.proposed_action_id != proposed_action.proposed_action_id
                or record.status != "completed"
                or record.executor != "wazuh"
            ):
                continue
            result = self.response_store.get_action_result(
                _action_result_id(record.response_action_id)
            )
            agent_ids.add(result.details.get("agent_id") if result is not None else None)

        if len(agent_ids) != 1:
            raise PermissionError("The locked agent could not be established.")

        (agent_id,) = agent_ids
        if not isinstance(agent_id, str) or not _AGENT_ID.fullmatch(agent_id) or agent_id == "000":
            raise PermissionError("The locked agent could not be established.")

        return self._send(
            proposed_action=proposed_action,
            op="unlock",
            agent_id=agent_id,
            duration_minutes=0,
            privileged=self._privileged(proposed_action),
        )


class WazuhAccountLockVerifier:
    """Reads the host's account-lock result (data.athenasec_account_lock) from the indexer."""

    def __init__(
        self,
        *,
        search_client,
        timeout_seconds: float = 60.0,
        poll_seconds: float = 5.0,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self.search_client = search_client
        self.timeout_seconds = timeout_seconds
        self.poll_seconds = poll_seconds
        self.sleep = sleep
        self.monotonic = monotonic

    def _observe(
        self,
        proposed_action: ProposedActionRecord,
        op: str,
        expected: str,
        details: dict[str, Any],
    ) -> StructuredVerificationObservation:
        query = {
            "size": 10,
            "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}],
            "query": {"bool": {"must": [
                {"term": {"data.athenasec_account_lock.action_id": proposed_action.proposed_action_id}},
                {"term": {"data.athenasec_account_lock.op": op}},
            ]}},
        }
        details = {
            "account": proposed_action.target,
            "op": op,
            "verification_source": "wazuh_indexer",
            **details,
        }
        deadline = self.monotonic() + self.timeout_seconds

        while True:
            for hit in self.search_client.search_alerts(query):
                result = (
                    ((hit.get("_source") or {}).get("data") or {})
                    .get("athenasec_account_lock")
                )
                if (
                    not isinstance(result, dict)
                    or result.get("action_id") != proposed_action.proposed_action_id
                    or result.get("op") != op
                    or result.get("account") != proposed_action.target
                ):
                    continue

                status = result.get("status")
                details = {
                    **details,
                    "status": status,
                    "locked": result.get("locked"),
                    "agent_id": result.get("agent_id"),
                    "reason": result.get("reason") or "",
                }
                if status == expected and result.get("locked") is (op == "lock"):
                    return StructuredVerificationObservation(
                        status="SUCCESS",
                        message=f"The host reported {proposed_action.target} {expected}.",
                        details=details,
                    )
                return StructuredVerificationObservation(
                    status="FAILED",
                    message=(
                        f"The host reported {status} for {op} of "
                        f"{proposed_action.target}: {details['reason'] or 'no reason given'}."
                    ),
                    details=details,
                )

            if self.monotonic() >= deadline:
                return StructuredVerificationObservation(
                    status="UNVERIFIED",
                    message=(
                        f"No {op} result for {proposed_action.target} reached the "
                        "Wazuh indexer in time."
                    ),
                    details=details,
                )

            self.sleep(self.poll_seconds)

    def verify(
        self,
        proposed_action: ProposedActionRecord,
        action_result: ActionExecutionResultRecord,
    ) -> StructuredVerificationObservation:
        observation = self._observe(
            proposed_action,
            "lock",
            "LOCKED",
            {"action_result_id": action_result.action_result_id},
        )
        expected_agent = action_result.details.get("agent_id")
        if observation.status == "SUCCESS" and observation.details.get("agent_id") != expected_agent:
            return StructuredVerificationObservation(
                status="FAILED",
                message="The lock result came from a different agent than the command was sent to.",
                details=observation.details,
            )
        return observation

    def verify_released(
        self,
        proposed_action: ProposedActionRecord,
    ) -> StructuredVerificationObservation:
        return self._observe(proposed_action, "unlock", "UNLOCKED", {})


@dataclass(frozen=True)
class WazuhAccountLockRuntime:
    executor: WazuhAccountLockExecutor

    verifier: WazuhAccountLockVerifier

    rollback_executor: WazuhAccountUnlockExecutor


def build_wazuh_account_lock_runtime_from_env(*, response_store, alert_store):
    from app.tools.evidence_provider import build_wazuh_indexer_client_from_env

    required = {
        name: os.getenv(name, "").strip()
        for name in (
            "WAZUH_API_URL",
            "WAZUH_API_USER",
            "WAZUH_API_PASSWORD",
            "ATHENASEC_ACCOUNT_LOCK_SIGNING_KEY_FILE",
        )
    }

    if not any(required.values()):
        return None

    missing = [name for name, value in required.items() if not value]
    if missing:
        raise RuntimeError(
            "Wazuh account-lock configuration is incomplete. Missing: "
            + ", ".join(missing)
        )

    key_file = required["ATHENASEC_ACCOUNT_LOCK_SIGNING_KEY_FILE"]
    read_endpoint_signing_key(key_file)

    fleet_max = int(
        os.getenv("ATHENASEC_ACCOUNT_LOCK_FLEET_MAX_PER_HOUR", str(DEFAULT_FLEET_MAX_PER_HOUR))
    )
    if fleet_max < 1:
        raise RuntimeError("ATHENASEC_ACCOUNT_LOCK_FLEET_MAX_PER_HOUR must be at least 1.")

    client = WazuhApiClient(
        base_url=required["WAZUH_API_URL"],
        user=required["WAZUH_API_USER"],
        password=required["WAZUH_API_PASSWORD"],
        verify=tls_verify("WAZUH_API"),
    )
    sender = {"client": client, "key_file": key_file, "response_store": response_store}

    return WazuhAccountLockRuntime(
        executor=WazuhAccountLockExecutor(
            alert_store=alert_store,
            fleet_max_per_hour=fleet_max,
            **sender,
        ),
        verifier=WazuhAccountLockVerifier(
            search_client=build_wazuh_indexer_client_from_env(),
        ),
        rollback_executor=WazuhAccountUnlockExecutor(**sender),
    )
