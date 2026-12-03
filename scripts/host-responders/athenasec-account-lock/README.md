# AthenaSec account lock (host responder)

Wazuh Active Response script that locks or unlocks a local account on a monitored host.
The backend sends an HMAC-signed command through the Wazuh manager API; the format is in
`platform/backend/docs/account-lock-contract.md`. **Linux only** (needs `usermod`,
`passwd`, `chage`, `pkill`, and `systemd-run`; `loginctl` is used when present).

## Install (on each monitored host, as root)

```sh
install -o root -g wazuh -m 0750 athenasec-account-lock.py /var/ossec/active-response/bin/athenasec-account-lock.py
install -d -o root -g root -m 0700 /etc/athenasec /etc/athenasec/secrets /etc/athenasec/secrets/endpoint
# same 32+ byte secret the backend uses (ATHENASEC_ACCOUNT_LOCK_SIGNING_KEY_FILE)
install -o root -g root -m 0600 /dev/stdin /etc/athenasec/secrets/endpoint/account-lock.key   # paste key, Ctrl-D
# accounts that must never be locked, one per line (root is always protected)
install -o root -g root -m 0600 /dev/null /etc/athenasec/account-lock-never.txt
install -d -o root -g root -m 0700 /var/lib/athenasec/account-lock
install -d -o root -g root -m 0750 /var/log/athenasec
```

1. Add `wazuh/ossec-agent-localfile.xml` to the agent `ossec.conf`, then `systemctl restart wazuh-agent`.
2. On the manager, add `wazuh/local_rules.xml` to `local_rules.xml` and (optionally) the blocks in
   `wazuh/ossec-manager-ar.xml`, then `systemctl restart wazuh-manager`.
3. Check: the agent runs the script as root; `/var/log/athenasec/account-lock.json` gains one line per command.

## Guardrails (all fail closed; a refusal still writes a `REFUSED` line)

- Signature: HMAC-SHA256 over the canonical document, `hmac.compare_digest`. The key file must be a
  regular, root-owned file with no group/other bits and at least 32 bytes.
- Exact field set, version 1, op `lock`/`unlock`, duration 1-60 (lock) or 0 (unlock),
  `expires_at = issued_at + 120`, 60 s clock skew either side.
- `agent_id` must equal the first field of `/var/ossec/etc/client.keys`; ids and account names are regex-checked.
- Replay: `(action_id, op, nonce)` is recorded in `/var/lib/athenasec/account-lock/replay`; repeats are refused.
- Lock refusals: unknown account, root, uid 0, uid < 1000, names in the never-list (must be root-owned, 0600).
- Last administrator: if the target is in `sudo`, `wheel` or `admin` (primary or supplementary), at least one
  other member must exist with uid >= 1000, a real login shell, and not be locked, otherwise the lock is refused.
- Lock: saves prior password-lock and expiry state, then `usermod -L`, `usermod -e 1`, ends the user's sessions
  (`loginctl terminate-user`, `pkill -KILL -u`), schedules `systemd-run --on-active=<duration+5>m` to run
  `athenasec-account-lock.py fallback-unlock <action_id>`, and re-checks that the account is locked. If the
  timer cannot be set or the check fails, the lock is rolled back and the result is `FAILED`.
- Unlock: only undoes a lock this script recorded for that account, restores the saved expiry, and does not
  unlock an account that was already locked before AthenaSec. The fallback timer is cancelled and the result re-checked.
- `fallback-unlock` is a local mode: root only, no signature, and only for an `action_id` recorded in the state dir.
- No shell is used; commands run with argument lists, resolved absolute paths and timeouts. Secrets are never logged.

## Result log

One JSON line per command in `/var/log/athenasec/account-lock.json` (status `LOCKED`, `UNLOCKED`, `REFUSED`,
`FAILED`). `locked` is the account's lock state after the command (for `UNLOCKED` it stays true when the account
was locked before AthenaSec). Rules 100950 (level 3) and 100951 (level 10, REFUSED/FAILED) index it.

## Tests

```sh
python3 -m pytest
```
