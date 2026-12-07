"""Confirm that an exact, signed mutation remains authorized by published policy."""

import hashlib
import hmac
import json
import secrets
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit


def policy_url(value):
    if not isinstance(value, str):
        raise PermissionError("A configured HTTPS policy authority is required")
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query
            or parts.fragment or parts.path != "/api/v1/enforcement/confirm"):
        raise PermissionError("Invalid current policy authority URL")
    return value


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PermissionError("Policy authority redirects are not allowed")


def confirm_current_policy(url, grant, key, *, ca_file=None):
    challenge = secrets.token_hex(16)
    request = urllib.request.Request(policy_url(url), method="POST",
                                     data=_canonical({"challenge": challenge, "grant": grant}),
                                     headers={"Content-Type": "application/json"})
    context = ssl.create_default_context(cafile=ca_file)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                         urllib.request.HTTPSHandler(context=context))
    for attempt in range(3):
        try:
            with opener.open(request, timeout=4) as connection:
                raw = connection.read(4097)
            break
        except urllib.error.HTTPError as exc:
            if exc.code != 409 or attempt == 2:
                raise PermissionError("Current policy authority rejected the exact operation") from exc
            time.sleep(0.25)
    if len(raw) > 4096:
        raise PermissionError("Invalid current policy response size")
    result = json.loads(raw)
    if not isinstance(result, dict) or set(result) != {"challenge", "grant_sha256", "expires_at", "proof"}:
        raise PermissionError("Invalid current policy response")
    payload = {field: result[field] for field in ("challenge", "grant_sha256", "expires_at")}
    proof = hmac.digest(key, b"athenasec/current-policy/v1\x00" + _canonical(payload), "sha256").hex()
    if (not isinstance(result["proof"], str) or not hmac.compare_digest(result["proof"], proof)
            or payload["challenge"] != challenge
            or payload["grant_sha256"] != hashlib.sha256(_canonical(grant)).hexdigest()
            or type(payload["expires_at"]) is not int
            or not 0 < payload["expires_at"] - int(time.time()) <= 10):
        raise PermissionError("Current policy proof is stale or mismatched")
