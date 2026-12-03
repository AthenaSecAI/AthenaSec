# Automatic account lock: signed command contract

The backend locks an account on a monitored Linux host without Cortex. It sends a
signed command through the Wazuh manager API (`PUT /active-response`). The Wazuh agent
on the host runs `athenasec-account-lock.py`, which checks the signature and locks or
unlocks the account. The host writes the result to a JSON log that Wazuh indexes, and
the backend reads it back from the Wazuh indexer to verify the result.

## Document

```json
{
  "version": 1,
  "action_id": "PACT-...",
  "op": "lock",
  "agent_id": "001",
  "account": "alice",
  "duration_minutes": 30,
  "privileged": false,
  "issued_at": 1764770000,
  "expires_at": 1764770120,
  "nonce": "32 lowercase hex characters"
}
```

- `op` is `lock` or `unlock`. `duration_minutes` is an integer from 1 to 60 for
  `lock`, and 0 for `unlock`.
- `expires_at` is `issued_at + 120`. The host refuses expired or future-dated documents
  (60 seconds of clock skew allowed).
- `canonical(x)` = `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()`.
- `signature` = lowercase hex `HMAC-SHA256(key, canonical(document))`.

## Envelope

The Active Response argument is `base64.urlsafe_b64encode(canonical({"document": document, "signature": signature})).decode("ascii")`.

The API call is `PUT {WAZUH_API_URL}/active-response?agents_list={agent_id}` with the body
`{"command": "!athenasec-account-lock.py", "arguments": [envelope]}`. The agent receives it
on stdin as Wazuh 4.x AR JSON. The envelope is at `parameters.extra_args[0]`.

## Key

There is one shared 32+ byte secret.

- **Backend:** reads the file named by `ATHENASEC_ACCOUNT_LOCK_SIGNING_KEY_FILE` with the
  existing `read_endpoint_signing_key`.
- **Host:** reads `/etc/athenasec/secrets/endpoint/account-lock.key`, which must be
  owned by root with mode 0600 or 0400.

## Result log

The host appends one line per command to `/var/log/athenasec/account-lock.json`:

```json
{"athenasec_account_lock": {"action_id": "PACT-...", "op": "lock", "agent_id": "001", "account": "alice", "status": "LOCKED", "locked": true, "reason": "", "at": "2026-12-03T12:00:00Z"}}
```

`status` is one of `LOCKED`, `UNLOCKED`, `REFUSED` or `FAILED`. Wazuh reads the file as
`<log_format>json</log_format>`, and rule 100950 indexes it. The fields land in the
indexer as `data.athenasec_account_lock.*`.
