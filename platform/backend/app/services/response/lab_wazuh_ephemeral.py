"""Lab-only, short-lived Wazuh API JWT for a single already authorized Cortex job.

The token passes through Cortex's job data and is therefore not a production
credential distribution design. ONLY a dedicated agent-001-scoped RBAC service
account may be used; default admin accounts are rejected. No password is passed
into Cortex or included in reports or audits.
"""
from __future__ import annotations

import base64
import json
import ipaddress
import os
import re
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

USER = re.compile(r"^[A-Za-z0-9_.@-]{2,100}$")
JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
PUBLIC_CA_LIMIT = 32768
FORBIDDEN_USERS = frozenset({"wazuh", "wazuh-wui", "admin", "root", "administrator"})


def _protected_file(path: str, *, secret: bool) -> Path:
    file = Path(path)
    if not file.is_absolute():
        raise PermissionError("Absolute credential path required")
    info = file.lstat()
    if not stat.S_ISREG(info.st_mode) or file.is_symlink():
        raise PermissionError("Untrusted credential file type")
    if secret and (info.st_mode & 0o077 or info.st_uid not in (0, os.geteuid())):
        raise PermissionError("Unsafe credential owner or permissions")
    if not secret and (info.st_mode & 0o022):
        raise PermissionError("Writable public trust anchor")
    return file


def _jwt_exp(token: str, now: int) -> int:
    if not JWT.fullmatch(token):
        raise PermissionError("Wazuh returned an invalid JWT")
    try:
        fragment = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(fragment + "=" * (-len(fragment) % 4)))
    except (ValueError, UnicodeError, TypeError) as exc:
        raise PermissionError("Wazuh returned unreadable JWT claims") from exc
    expiry = data.get("exp") if isinstance(data, dict) else None
    if type(expiry) is not int or expiry <= now + 20 or expiry > now + 1800:
        raise PermissionError("Wazuh JWT expiry is missing, expired, or too long")
    return expiry


class LabWazuhCredentialIssuer:
    """Get an ephemeral JWT after the backend has signed and reserved an action."""

    def __init__(self, *, api_url: str, worker_url: str, user: str,
                 password_file: str, ca_file: str, client=None):
        def verified_https(url):
            parsed = urlsplit(url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
                raise PermissionError("Wazuh URLs must be HTTPS origins")
            return url.rstrip("/")

        self.api_url = verified_https(api_url)
        self.worker_url = verified_https(worker_url)
        if not isinstance(user, str) or not USER.fullmatch(user) or user.lower() in FORBIDDEN_USERS:
            raise PermissionError("A non-admin, dedicated Wazuh API service account is required")
        self.user = user
        self.password_file = _protected_file(password_file, secret=True)
        self.ca_file = _protected_file(ca_file, secret=False)
        pem = self.ca_file.read_text(encoding="ascii")
        if not pem.startswith("-----BEGIN CERTIFICATE-----") or len(pem) > PUBLIC_CA_LIMIT:
            raise PermissionError("Invalid or oversized pinned Wazuh certificate")
        self.ca_pem = pem
        self.client = client

    @classmethod
    def from_environment(cls):
        names = {
            "api_url": "ATHENASEC_WAZUH_ISSUER_URL",
            "worker_url": "ATHENASEC_WAZUH_WORKER_URL",
            "user": "ATHENASEC_WAZUH_RESPONSE_USER",
            "password_file": "ATHENASEC_WAZUH_RESPONSE_PASSWORD_FILE",
            "ca_file": "ATHENASEC_WAZUH_RESPONSE_CA_FILE",
        }
        settings = {k: os.environ.get(v, "") for k, v in names.items()}
        if not all(settings.values()):
            raise PermissionError("Incomplete guarded lab Wazuh credential configuration")
        return cls(**settings)

    def issue(self) -> dict:
        password = self.password_file.read_text(encoding="utf-8").strip()
        if not 12 <= len(password) <= 512:
            raise PermissionError("Invalid Wazuh service credential")
        def request(client):
            response = client.post(
                self.api_url + "/security/user/authenticate",
                params={"raw": "true"}, auth=(self.user, password),
                headers={"Accept": "text/plain"},
            )
            response.raise_for_status()
            token = response.text.strip()
            now = int(time.time())
            expiry = _jwt_exp(token, now)
            result = {"url": self.worker_url, "jwt": token,
                      "ca_pem": self.ca_pem, "expires_at": expiry}
            connect_ip = os.environ.get("ATHENASEC_WAZUH_WORKER_CONNECT_IP", "").strip()
            if connect_ip:
                address = ipaddress.ip_address(connect_ip)
                if (
                    self.worker_url != "https://localhost:55000"
                    or address.version != 4 or not address.is_private
                    or address.is_loopback or address.is_link_local
                    or address.is_multicast or address.is_unspecified
                ):
                    raise PermissionError("Invalid lab Docker gateway route")
                result["connect_ip"] = str(address)
            return result
        if self.client is not None:
            return request(self.client)
        with httpx.Client(timeout=8.0, verify=str(self.ca_file), trust_env=False) as client:
            return request(client)
