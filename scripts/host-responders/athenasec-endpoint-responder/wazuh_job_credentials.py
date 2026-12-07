"""Validate the ephemeral lab-only Wazuh API bearer token in Cortex job input.

Cortex job data must not be returned in reports or printed. The token never
appears in Docker image layers or an environment file.
"""
import base64
import json
import re
import ssl
import ipaddress
import time
from urllib.parse import urlsplit

JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def validate_relay_credentials(value):
    if not isinstance(value, dict) or set(value) not in (
        {"url", "jwt", "ca_pem", "expires_at"},
        {"url", "jwt", "ca_pem", "expires_at", "connect_ip"},
    ):
        raise PermissionError("Untrusted Wazuh relay credential contract")
    url, token, pem, expiry = (value[k] for k in ("url", "jwt", "ca_pem", "expires_at"))
    if not isinstance(url, str) or len(url) > 512:
        raise PermissionError("Invalid Wazuh address")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise PermissionError("Wazuh API requires HTTPS origin")
    if not isinstance(token, str) or len(token) > 10000 or not JWT.fullmatch(token):
        raise PermissionError("Invalid JWT")
    if type(expiry) is not int or expiry <= int(time.time()) + 10 or expiry > int(time.time()) + 1800:
        raise PermissionError("Unacceptable JWT expiration")
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, UnicodeError, TypeError) as exc:
        raise PermissionError("Invalid JWT claims") from exc
    if not isinstance(claims, dict) or claims.get("exp") != expiry:
        raise PermissionError("JWT expiration mismatch")
    if not isinstance(pem, str) or not pem.startswith("-----BEGIN CERTIFICATE-----") or len(pem) > 32768:
        raise PermissionError("Invalid Wazuh trust anchor")
    try:
        tls_context = ssl.create_default_context(cadata=pem)
    except ssl.SSLError as exc:
        raise PermissionError("Untrusted Wazuh CA certificate") from exc
    result = {"url": url.rstrip("/"), "jwt": token, "tls_context": tls_context}
    if "connect_ip" in value:
        if result["url"] != "https://localhost:55000":
            raise PermissionError("Gateway requires certificate-validated localhost:55000")
        try:
            address = ipaddress.ip_address(value["connect_ip"])
        except (ValueError, TypeError) as exc:
            raise PermissionError("Invalid Docker gateway IP") from exc
        if (
            address.version != 4 or not address.is_private or address.is_loopback
            or address.is_link_local or address.is_multicast or address.is_unspecified
        ):
            raise PermissionError("Unsafe Docker gateway IP")
        result["connect_ip"] = str(address)
    return result
