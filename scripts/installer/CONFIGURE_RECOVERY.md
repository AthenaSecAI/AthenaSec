# AthenaSec existing-installation recovery (safe source-level utility)

The `configure.sh` tool is **not** a replacement for `install.sh` and must not be assumed to provision functional firewall responders. This utility never starts/stops services, executes responders, changes firewall rules, or regenerates API keys. Only an explicit `--apply` can update existing backend configuration after API validation and an interactive `APPLY` confirmation.

## Preconditions

- Use this tool only after identifying the **actual** backend `.env` file used by the running systemd/container process. The default is `/opt/athenasec/platform/backend/.env`. The backend port may be **8010**, so do not assume it is 8000.
- Cortex must already be installed and responding, with a valid API key in `.env` or `/etc/athenasec/secrets/cortex/athenasec-service-api-key`.
- The Cortex base URL must be set in the backend `.env`, or passed via `--cortex-url`. The tool requires a valid HTTPS certificate by default; for an existing self-signed local endpoint, use `--ca-bundle /path/to/ca.pem`. `--insecure-local` is an explicit diagnostic option for loopback addresses only.
- Cortex must already have **enabled and suitably configured** IP responders. The utility checks the organization's API list (`GET /api/responder/type/ip`), not firewall side effects. Configuration does not provision or enable responders.
- Run with permissions appropriate for the backend `.env` and secret store. Avoid copying secret values into terminal logs.

## Commands

From `infrastructure/installer`:

```bash
sudo ./configure.sh --status
sudo ./configure.sh --validate
sudo ./configure.sh --interactive --component cortex
sudo ./configure.sh --dry-run --block-id 'actual-enabled-id'
sudo ./configure.sh --apply --block-id 'actual-enabled-id' --unblock-id 'actual-enabled-id' --verify-id 'actual-enabled-id'
```

The last example is **illustrative syntax only**. Replace each argument with a **different** Cortex-enabled responder ID matching its function. Invalid or duplicate IDs are rejected. No API key is ever printed. Each write makes a mode-0600 dated `.env` backup. The operation refuses to overwrite existing nonempty responder IDs or modify a symlink.

Other inspection commands:

```bash
sudo ./configure.sh --repair --component cortex
sudo ./configure.sh --status --backend-env /custom/path/backend/.env
```

`--repair` currently performs **safe inspection and selected ID reconciliation only**. It does not install responder assets or repair firewall enforcement.

### After applying

1. Verify the backup was created and the intended `.env` values changed.
2. Verify the live systemd/container configuration actually consumes that `.env`. The tool does **not** restart services; any restart requires operator approval.
3. Run `--validate` again after the API key and URL are confirmed.
4. Check the backend's *actual* runtime health endpoint after an approved restart. A configured runtime is not proof of execution.
5. In a separately approved isolated lab, test **block → independently verify → unblock → independently verify restored** on a disposable test IP, with explicit authorization. Never use a management IP or protected internal range.
6. Preserve the baseline backup. To roll back, stop/coordinate the backend with the operator and restore the specific `.env.bak-...` file to `.env` with mode `0600`. Do not blindly restore older credentials.

### Design limitations / unresolved

- Does not automatically discover the semantic mapping from responder names to block/unblock/verify. Administrators must choose and validate the actual responders.
- Does not create responder definitions, enable Cortex responders, mount firewall permissions, or perform network enforcement.
- Does not prove the Cortex responder job lifecycle, verification report semantics, or rollback safety.
- Does not automatically provision PostgreSQL, backend systemd services, Ollama or migrations.
- Does not mutate the live machine; only the offline copy of the source was changed during development.
