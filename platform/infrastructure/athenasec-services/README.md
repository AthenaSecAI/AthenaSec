# AthenaSec services

The application runs under dedicated non-root system accounts from `/opt/athenasec/platform`.

| Service | Identity | Listener |
| --- | --- | --- |
| AthenaSec backend | `athenasec` | `127.0.0.1:8010` |
| AthenaSec web | `athenasec-web` | `0.0.0.0:5180` |

For a fresh installation, stage the source under `/opt/athenasec` with a non-root project owner. Provision a dedicated PostgreSQL database and application role. Install a root-owned mode-0600 `platform/backend/.env` using the sanitized example and your separately supplied integration credentials. Run the fresh [application installer](../installer/install-application.sh). It builds the backend and frontend under the project owner, runs migrations under the backend identity, and starts the two application units with the console hold.

Provision Cortex, the authenticated Wazuh route, MISP, and Ollama with their documented credentials and transports. Review approved scopes, matching backend and expiry responder configuration, independent verification, and recovery before enabling production response. The [response capabilities](../../backend/docs/response-capabilities.md) and [service identity runbook](service-identity/README.md) describe the supported release gates. The [disconnected scheduler lab](../cortex-scheduler-lab/README.md) provides the disposable demonstration.

For an existing production instance, retain its installed service identities and database. The guarded final activation procedure validates a reviewed deployment manifest, activates the browser stop route, and keeps the console and expiry holds. The Administrator stop blocks new actions. Restoration of an already approved containment stays available through the independent expiry checks whenever the expiry runner is authorized and active.

The browser response mode control persists an administrator's choice without changing the emergency stop state. A deployment hold still prevents enforcement. Both response modes preserve mandatory approval for disruptive actions.

The policy editor retains previously published configurable exclusions. Publish new site-specific exclusions in Administrator Protections. The host worker discovers interface addresses, route next hops and management peers independently. The private IPv4 path still requires a genuine native event or an exact remote enrollment and a published enforcement scope. Existing deployment safety overrides continue to be honored; review and migrate those values before removing any override.
