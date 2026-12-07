from app.services.cortex.remote_firewall_grant import published_firewall_version
import os
from app.services.cortex.enforcement_binding import load_enforcement_bindings

import httpx

from app.services.http_tls import tls_verify
from dataclasses import dataclass

from app.services.cortex.cortex_client import (
    HttpCortexClient,
)
from app.services.cortex.cortex_executor import (
    CortexResponseExecutor,
)
from app.services.cortex.structured_cortex_executor import (
    CortexStructuredActionExecutor,
    CortexStructuredRollbackExecutor,
)
from app.services.cortex.structured_cortex_verifier import (
    CortexBlockIpStateVerifier,
)


class StructuredCortexConfigurationError(RuntimeError):
    """A local configuration error that leaves Cortex adapters unavailable."""


@dataclass(
    frozen=True,
)
class StructuredCortexRuntime:
    executor: CortexStructuredActionExecutor

    verifier: CortexBlockIpStateVerifier

    rollback_executor: (
        CortexStructuredRollbackExecutor
    )


def _configured(
    value: str | None,
) -> bool:
    return (
        value is not None
        and bool(
            value.strip()
        )
    )


def build_cortex_response_executor_from_env():
    cortex_url = os.getenv(
        "CORTEX_URL"
    )

    cortex_api_key = os.getenv(
        "CORTEX_API_KEY"
    )

    responder_id = os.getenv(
        "CORTEX_BLOCK_IP_RESPONDER_ID"
    )

    values = [
        cortex_url,
        cortex_api_key,
        responder_id,
    ]

    configured_count = sum(
        _configured(value)
        for value in values
    )

    if configured_count == 0:
        return None

    if configured_count != len(
        values
    ):
        raise RuntimeError(
            "Cortex configuration is incomplete. "
            "CORTEX_URL, CORTEX_API_KEY, and "
            "CORTEX_BLOCK_IP_RESPONDER_ID "
            "must all be configured together."
        )

    client = HttpCortexClient(
        base_url=cortex_url,
        api_key=cortex_api_key,
        verify=tls_verify("CORTEX"),
        responder_id=responder_id,
    )

    return CortexResponseExecutor(
        client=client
    )


def _cortex_endpoint(value: str) -> httpx.URL:
    url = httpx.URL(value.strip())
    if url.scheme not in {"http", "https"} or not url.host or url.userinfo or url.query or url.fragment:
        raise ValueError("Cortex requires an HTTP(S) base URL without credentials, query, or fragment.")
    return url


def build_structured_cortex_runtime_from_env():
    cortex_url = os.getenv(
        "CORTEX_URL"
    )

    cortex_api_key = os.getenv(
        "CORTEX_API_KEY"
    )

    block_responder_id = os.getenv(
        "CORTEX_BLOCK_IP_RESPONDER_ID"
    )

    unblock_responder_id = os.getenv(
        "CORTEX_UNBLOCK_IP_RESPONDER_ID"
    )

    verify_responder_id = os.getenv(
        "CORTEX_VERIFY_BLOCK_IP_RESPONDER_ID"
    )

    structured_requested = any(
        _configured(value)
        for value in (
            block_responder_id,
            unblock_responder_id,
            verify_responder_id,
        )
    )

    if not structured_requested:
        return None

    required = {
        "CORTEX_URL": cortex_url,
        "CORTEX_API_KEY": (
            cortex_api_key
        ),
        "CORTEX_BLOCK_IP_RESPONDER_ID": (
            block_responder_id
        ),
        "CORTEX_UNBLOCK_IP_RESPONDER_ID": (
            unblock_responder_id
        ),
        "CORTEX_VERIFY_BLOCK_IP_RESPONDER_ID": (
            verify_responder_id
        ),
    }

    missing = [
        name
        for name, value
        in required.items()
        if not _configured(
            value
        )
    ]

    if missing:
        raise StructuredCortexConfigurationError(
            "Structured Cortex configuration "
            "is incomplete. Missing: "
            + ", ".join(
                missing
            )
        )

    try:
        cortex_url = str(_cortex_endpoint(cortex_url))
    except (httpx.InvalidURL, ValueError) as exc:
        raise StructuredCortexConfigurationError("The structured Cortex base URL is invalid.") from exc

    block_responder_id = block_responder_id.strip()
    unblock_responder_id = unblock_responder_id.strip()
    verify_responder_id = verify_responder_id.strip()
    if len({block_responder_id, unblock_responder_id, verify_responder_id}) != 3:
        raise StructuredCortexConfigurationError(
            "Structured Cortex requires distinct dispatch, verification, and rollback responders."
        )
    cortex_api_key = cortex_api_key.strip()

    try:
        verify = tls_verify("CORTEX")
    except (OSError, ValueError) as exc:
        raise StructuredCortexConfigurationError(
            "Structured Cortex TLS trust could not be initialized."
        ) from exc

    block_client = HttpCortexClient(
        base_url=cortex_url,
        api_key=cortex_api_key,
        verify=verify,
        require_job_identity=True,
        responder_id=(
            block_responder_id
        ),
    )

    verify_client = HttpCortexClient(
        base_url=cortex_url,
        api_key=cortex_api_key,
        verify=verify,
        require_job_identity=True,
        responder_id=(
            verify_responder_id
        ),
    )

    unblock_client = HttpCortexClient(
        base_url=cortex_url,
        api_key=cortex_api_key,
        verify=verify,
        require_job_identity=True,
        responder_id=(
            unblock_responder_id
        ),
    )

    try:
        bindings = load_enforcement_bindings()
    except (OSError, ValueError) as exc:
        raise StructuredCortexConfigurationError("Cortex enforcement enrollment could not be validated.") from exc
    local_ids = {block_responder_id, unblock_responder_id, verify_responder_id}
    if any(local_ids.intersection(binding.responders) for binding in bindings.values()):
        raise StructuredCortexConfigurationError("Enrolled responder IDs must be distinct from legacy IDs.")
    enrolled = [
        {
            pin: HttpCortexClient(
                base_url=cortex_url, api_key=cortex_api_key, verify=verify,
                responder_id=binding.responders[index], enforcement_id=binding.enforcement_id,
                enforcement_kind=binding.kind, monitored_asset=binding.host,
                current_firewall_policy=lambda: published_firewall_version(os.getenv("ATHENASEC_DATABASE_URL")),
            )
            for pin, binding in bindings.items()
        }
        for index in range(3)
    ]

    return StructuredCortexRuntime(
        executor=(
            CortexStructuredActionExecutor(
                client=block_client, enrolled_clients=enrolled[0],
            )
        ),
        verifier=(
            CortexBlockIpStateVerifier(
                client=verify_client, enrolled_clients=enrolled[1],
            )
        ),
        rollback_executor=(
            CortexStructuredRollbackExecutor(
                client=unblock_client, enrolled_clients=enrolled[2],
            )
        ),
    )


def probe_ip_responder_inventory(*, transport: httpx.BaseTransport | None = None) -> dict:
    """Check the configured Cortex organization using authenticated, verified HTTPS."""
    responders = {
        role: os.getenv(variable, "").strip()
        for role, variable in (
            ("dispatch", "CORTEX_BLOCK_IP_RESPONDER_ID"),
            ("rollback", "CORTEX_UNBLOCK_IP_RESPONDER_ID"),
            ("verification", "CORTEX_VERIFY_BLOCK_IP_RESPONDER_ID"),
        )
    }

    def result(status, listed=None):
        return {
            "status": status,
            "responders": {
                role: {
                    "configured": bool(responder),
                    "listed": bool(responder and responder in listed) if listed is not None else None,
                }
                for role, responder in responders.items()
            },
        }

    base = os.getenv("CORTEX_URL", "").strip().rstrip("/")
    api_key = os.getenv("CORTEX_API_KEY", "").strip()
    if not (base and api_key):
        return result("unconfigured")

    try:
        url = _cortex_endpoint(base)
    except (httpx.InvalidURL, ValueError):
        return result("verified_https_required")
    if url.scheme != "https":
        return result("verified_https_required")
    try:
        verify = tls_verify("CORTEX")
    except (OSError, ValueError):
        return result("invalid_tls_or_url")
    configured_ids = [responder for responder in responders.values() if responder]
    if len(set(configured_ids)) != len(configured_ids):
        return result("conflicting_responder_roles")
    if verify is False:
        return result("verified_https_required")

    try:
        with httpx.Client(verify=verify, timeout=5, follow_redirects=False, transport=transport) as client:
            response = client.get(
                f"{base}/api/responder/type/ip",
                headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
            )
    except (httpx.RequestError, httpx.InvalidURL, ValueError):
        return result("unreachable")
    if response.status_code in {401, 403}:
        return result("authentication_or_permissions_failed")
    if response.status_code != 200:
        return result("inventory_request_failed")

    try:
        payload = response.json()
    except ValueError:
        return result("invalid_inventory")
    if not isinstance(payload, list):
        return result("invalid_inventory")
    listed = set()
    for entry in payload:
        identifier = (entry.get("id") or entry.get("_id")) if isinstance(entry, dict) else None
        if not isinstance(identifier, str) or not identifier:
            return result("invalid_inventory")
        listed.add(identifier)

    status = "listed" if all(responder in listed for responder in responders.values()) else "incomplete_inventory"
    return result(status, listed)
