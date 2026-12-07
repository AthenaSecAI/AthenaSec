"""Exact, durable Cortex-to-endpoint relay over the existing backend."""

import base64
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

import httpx
import psycopg

from app.services.cortex.endpoint_authorization import canonical
from app.services.cortex.enrolled_dispatch import PRIMARY_MUTATIONS
from app.services.response.lab_wazuh_ephemeral import LabWazuhCredentialIssuer
from app.services.cortex.enrolled_operation_catalogue import ROLE_BY_OPERATION

SOCKET = "/run/athenasec-enrolled-local/receiver.sock"
RECEIPT_PATH = "/var/lib/athenasec/endpoint/production-process/wazuh-process-receipts.jsonl"
LOCAL_RECEIPT_PATH = "/var/lib/athenasec/endpoint/manager-local/wazuh-process-receipts.jsonl"
DDL = """
CREATE TABLE IF NOT EXISTS enrolled_relay_grants (
    nonce text PRIMARY KEY, digest text NOT NULL,
    expires_at bigint NOT NULL, claimed boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS enrolled_relay_grants_expiry ON enrolled_relay_grants (expires_at);
"""


def checked_https(value, path):
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment
            or url.path != path):
        raise PermissionError("An exact verified HTTPS endpoint is required")
    return value


class RelayJournal:
    def __init__(self, database_url):
        self.database_url = database_url

    def check(self):
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            db.execute("SELECT nonce,digest,expires_at,claimed FROM enrolled_relay_grants LIMIT 0")

    def reserve(self, grant):
        auth = grant["authorization"]
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            db.execute("DELETE FROM enrolled_relay_grants WHERE expires_at < %s", (int(time.time()) - 900,))
            result = db.execute("INSERT INTO enrolled_relay_grants(nonce,digest,expires_at) VALUES (%s,%s,%s) "
                                "ON CONFLICT DO NOTHING",
                                (auth["nonce"], hashlib.sha256(canonical(grant)).hexdigest(), auth["expires_at"]))
            if result.rowcount != 1:
                raise PermissionError("Cortex relay nonce was already reserved")

    def claim(self, grant):
        auth = grant["authorization"]
        with psycopg.connect(self.database_url, connect_timeout=3) as db:
            result = db.execute("UPDATE enrolled_relay_grants SET claimed=true "
                                "WHERE nonce=%s AND digest=%s AND expires_at>%s AND NOT claimed",
                                (auth["nonce"], hashlib.sha256(canonical(grant)).hexdigest(), int(time.time())))
            if result.rowcount != 1:
                raise PermissionError("No current unclaimed exact Cortex dispatch exists")


def authenticate(grant, key, *, now=None):
    if not isinstance(grant, dict):
        raise PermissionError("A signed endpoint request is required")
    fields = {"version", "agent_id", "asset_id", "action_id", "investigation_id", "operation", "target", "authorization"}
    if set(grant) not in (fields, fields | {"policy_version", "decision_id", "approval_id"}):
        raise PermissionError("Malformed signed endpoint request")
    authorization = grant["authorization"]
    if (not isinstance(authorization, dict) or set(authorization) != {"nonce", "issued_at", "expires_at", "signature"}
            or type(grant["version"]) is not int or grant["version"] != 2
            or grant["operation"] not in ROLE_BY_OPERATION or not isinstance(grant["target"], dict)):
        raise PermissionError("Invalid enrolled endpoint operation")
    issued, expires = authorization["issued_at"], authorization["expires_at"]
    current = int(time.time()) if now is None else now
    if (type(issued) is not int or type(expires) is not int or not issued <= current < expires <= issued + 60
            or not isinstance(authorization["nonce"], str) or not re.fullmatch(r"[a-f0-9]{32}", authorization["nonce"])):
        raise PermissionError("Endpoint relay request is expired or invalid")
    metadata = {name: value for name, value in authorization.items() if name != "signature"}
    payload = {name: value for name, value in grant.items() if name != "authorization"}
    signature = authorization["signature"]
    expected = hmac.digest(key, canonical({"payload": payload, "metadata": metadata}), "sha256").hex()
    if not isinstance(signature, str) or not hmac.compare_digest(expected, signature):
        raise PermissionError("Invalid endpoint relay signature")
    if (grant["operation"] in PRIMARY_MUTATIONS) != ("policy_version" in grant):
        raise PermissionError("Endpoint operation authorization class mismatch")


def manager_dispatch(grant):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(45)
        connection.connect(SOCKET)
        connection.sendall(canonical(grant) + b"\n")
        connection.shutdown(socket.SHUT_WR)
        with connection.makefile("rb") as message:
            reply = message.readline(1025)
    if reply != b'{"accepted":true}\n':
        raise PermissionError("Manager-local receiver did not accept the exact request")


def wazuh_dispatch(grant, asset, *, issuer, http_client_factory=httpx.Client):
    if asset.manager_local:
        raise PermissionError("Manager 000 must use the local receiver")
    session = issuer.issue()
    url = checked_https(issuer.api_url, "")
    encoded = base64.urlsafe_b64encode(canonical(grant)).decode("ascii")
    if len(encoded) > 8192:
        raise ValueError("Signed enrollment request is too large")
    with http_client_factory(verify=ssl.create_default_context(cafile=str(issuer.ca_file)), trust_env=False, timeout=8, follow_redirects=False) as client:
        headers = {"Authorization": "Bearer " + session["jwt"]}
        query = {"agents_list": asset.agent_id}
        lookup = client.get(url + "/agents", params=query, headers=headers)
        lookup.raise_for_status()
        payload = lookup.json()
        items = payload.get("data", {}).get("affected_items")
        if payload.get("error") != 0 or not isinstance(items, list) or len(items) != 1 or any(
            items[0].get(key) != value for key, value in {"id": asset.agent_id, "name": asset.agent_name, "status": "active"}.items()
        ):
            raise PermissionError("Exact Wazuh enrollment is inactive or mismatched")
        dispatch = client.put(url + "/active-response", params=query, headers=headers,
                              json={"command": "!athenasec-enrolled-process", "arguments": [encoded]})
        dispatch.raise_for_status()
        result = dispatch.json()
        affected = result.get("data", {}).get("affected_items")
        if (result.get("error") != 0 or not isinstance(affected, list) or len(affected) != 1
                or (affected[0] if isinstance(affected[0], str) else affected[0].get("id")) != asset.agent_id):
            raise PermissionError("Wazuh did not acknowledge the exact enrolled agent")


class EnrolledRelay:
    def __init__(self, *, journal, configuration, key_for, issuer=None, manager=manager_dispatch, commissioning=False):
        self.journal = journal
        self.configuration = configuration
        self.key_for = key_for
        self.issuer = issuer
        self.manager = manager
        self.commissioning = commissioning

    def dispatch(self, grant):
        if not isinstance(grant, dict) or not isinstance(grant.get("agent_id"), str):
            raise PermissionError("An exact enrolled destination is required")
        asset = self.configuration.endpoints.get(grant["agent_id"])
        operation = grant.get("operation")
        if (not isinstance(operation, str) or asset is None or asset.asset_id != grant.get("asset_id")
                or ROLE_BY_OPERATION.get(operation) not in asset.roles):
            raise PermissionError("The operation is outside this enrolled asset")
        if self.commissioning and operation in PRIMARY_MUTATIONS:
            raise PermissionError("Read-only commissioning does not authorize mutation")
        authenticate(grant, self.key_for(asset))
        self.journal.claim(grant)
        if asset.manager_local:
            self.manager(grant)
        else:
            if self.issuer is None:
                raise PermissionError("The scoped Wazuh relay credential is not configured")
            wazuh_dispatch(grant, asset, issuer=self.issuer)


def relay_issuer():
    # A dedicated service identity remains on the backend; Cortex jobs receive
    # only a signed action envelope and the relay's public trust information.
    user = os.environ.get("ATHENASEC_ENROLLED_WAZUH_USER", "")
    if not user:
        return None
    url = os.environ["ATHENASEC_ENROLLED_WAZUH_URL"]
    issuer = LabWazuhCredentialIssuer(api_url=url, worker_url=url, user=user,
                                      password_file=os.environ["ATHENASEC_ENROLLED_WAZUH_PASSWORD_FILE"],
                                      ca_file=os.environ["ATHENASEC_ENROLLED_WAZUH_CA_FILE"])
    return issuer
