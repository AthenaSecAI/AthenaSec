# AthenaSec service identities

The project owner manages the source under `/opt/athenasec`. The backend and containment expiry worker use the `athenasec` non-login account. The web service uses the separate `athenasec-web` non-login account. Create the identities with the supplied systemd-sysusers definition on a new host. The existing Wazuh forwarder retains its infrastructure identity and uses the system Python standard library.

Build the backend virtual environment at its final location, `/opt/athenasec/platform/backend/.venv`, from the application's pinned requirements. For the CPU service profile, use the upstream `xgboost-cpu` wheel at the pinned XGBoost version. The service launches Python with `-m uvicorn`, so the virtual environment does not depend on a launcher installed under a user's home directory. Keep the project source and dependencies readable to the service accounts. The runtime accounts should have no write access to source and no direct read access to the private backend dotenv file.

Systemd reads the environment files in their declared order and passes the effective values to the service. The service units set `PYTHON_DOTENV_DISABLED=1`. Run Alembic and development commands using their existing explicit environment configuration. PostgreSQL, TLS trust paths, and the selected model must remain available to the service account.

For an existing console release, the migration script takes a protected snapshot of the installed unit configuration and dotenv ACL. Its candidate-account preflight checks the actual systemd environment, the current PostgreSQL revision through a read-only connection, configured file readability, and Cortex inventory over verified TLS. It installs service-identity drop-ins, restarts the backend and website, and verifies their processes and health. The script preserves later environment drop-ins, the console profile, service names, ports, and worker startup conditions. It removes the former backend account's explicit dotenv ACL only after healthy activation. The Wazuh checkpoint is kept intact. Review the manager hook counts together with receipt history before choosing a production delivery route.

From a private operator terminal, for the existing console release:

```bash
sudo /usr/bin/bash /opt/athenasec/platform/infrastructure/athenasec-services/service-identity/migrate.sh
```

The migration creates `/etc/sysusers.d` if needed. The web unit uses Vite’s `--configLoader runner` so preview can read its configuration with a read-only project tree.

## Wazuh Manager delivery

The existing direct Manager hook on port 8010 is the configured production route. Keep the file forwarder inactive while that hook is configured. Its checkpoint is retained for a separately reviewed backlog reconciliation.

The guarded audit checks the installed Manager hook, running backend key, sender permissions, and a bounded sample of Agent 000 and Agent 001 alerts. The authenticated empty request must return HTTP 400 and creates no alert. Run with `--install-known-sender` to update the pinned historical or previously tested Manager sender after a protected backup. The exact historical 180-second timeout edit is also recognized. The updated sender retains the 180-second timeout. Another installed revision is rejected. When the pinned Git baseline remains accessible, the audit saves a full comparison in a root-only backup directory. The sender is loaded on subsequent deliveries. The audit leaves the Wazuh configuration, checkpoint, and service state intact.


The production Manager hook requires level 7 or higher. Assess recent qualifying alerts and durable receipts together before changing any filters. The backend records and deduplicates a valid delivery independently of the response execution gate.

### Failed containment observation

Run the installed `platform/backend/integrations/observe-failed-containment.py` with local sudo and the dedicated backend Python interpreter to inspect the failed expiry's documented local IPv4 enforcement set. The command reads the active backend’s PostgreSQL configuration, matches the failed obligation to the installed host responder roles, and lists the named nftables set. It reports target presence without printing the target, launching a Cortex job, or reconciling the obligation. An unavailable or ambiguous observation leaves the obligation open for review.

### Reconciliation and supervised release

The `app.services.containment.record_observed_expiry` command records an operator-confirmed absence for a specific failed expiry. It validates the original containment and stored rollback, holds the same target lock as the worker, and commits the reconciled expiry, recovery outcome, and new audit event in one PostgreSQL transaction. It retains the original failed audit event and attempt count. Use it only after an independent absence observation at the documented enforcement point.

Before a supervised release, run `python -m app.services.containment.supervised_preflight` from the production backend directory with its dedicated Python environment and an authorized database identity. Pass one `--dotenv` per backend environment file and one `--worker-dotenv` per expiry worker environment file, in the same precedence order as each unit. Include active overrides and the current console environment where each unit reads it. The preflight compares the two effective file profiles, validates TLS and local adapters, and reads current policy, persisted controls, and aggregate expiry state. The structured execution environment gate must agree across services. The persisted supervised mode and required per-action approval still apply. The preflight makes no production changes.

Keep the current console hold until a compatible enforcement point and authorized scope have been verified. Review investigation authentication and endpoint lab flags separately before any cutover. The preflight retains the approval, policy validation and containment obligation checks.

### Enforcement point compatibility and emergency stop

A scope accepted by the backend policy still needs a compatible enforcement point. The installed local host responder rejects non-global IPv4 addresses, apart from its existing topology-checked isolated benchmark exception. The production TEST-NET-1 scope is valid policy data and remains held by the supervised preflight. Use a compatible isolated route for documented synthetic targets. Keep the console hold and expiry condition in place while the scope and responder are incompatible.

The top-bar Kill Switch can stop response execution through an Administrator browser session with a valid CSRF token. The backend records the actor, reason, and control version in the durable runtime history. Repeating a confirmed stop stays stopped. Re-enabling execution and changing the runtime mode remain on the separately keyed operator-control interface. The switch reports operator stop, the effective execution hold, and an unavailable backend separately.
