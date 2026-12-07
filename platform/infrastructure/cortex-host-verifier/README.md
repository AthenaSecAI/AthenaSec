# AthenaSec host IPv4 responders

The host responder manages the dedicated IPv4 nftables set on the host ingress path. It is bound to the Docker bridge and uses a service token. The installed target rules exclude protected ranges and non-global IPv4 addresses apart from the existing topology-checked benchmark exception.

Verification lists the named set and checks exact IP membership. It leaves the set and chain untouched. An unavailable, missing, malformed or unsupported set produces an error. Block and unblock success require the requested resulting membership. The backend waits for a successful Cortex job report and requests independent verification before recording containment or restoration.

The responder package can be tested without a host firewall by running its HTTP verification tests with a fixture-backed nftables interface. The TEST-NET-1 target can be observed in the fixture and the production responder still denies a block for that target. A genuine synthetic enforcement test requires a separate authorized enforcement point, Cortex organization and disposable response database. Backend and expiry settings must identify that same enforcement point.

For the known installed service, activate the reviewed verifier with `sudo /usr/bin/bash /opt/athenasec/platform/infrastructure/cortex-host-verifier/activate.sh`. The script requires the existing console hold, checks the named set and chain, verifies the installed source revision, and takes a protected backup. It restarts only the host firewall responder. The expiry condition and backend service remain in place.

The refreshed source contains an opt-in IPv6 adapter with its own `ip6 athenasec blocked_ips` set. The refresh procedure retains the existing IPv4-only profile, refuses unreviewed unit overrides, and verifies the current read-only HTTP route before and after an upgrade. It retains the console and expiry holds and restores the previous helper if postflight fails.

Production IPv6 needs a separately approved set of globally routable unicast scopes, the new file responder build selected for all three Cortex roles, and read-only verification of the installed host and responder path before any release. The daemon rejects ambiguous addresses and the host's own IPv6 addresses. Keep scopes stable until active containments are independently restored. Synthetic scopes belong exclusively to the disconnected lab.

The build recipe and the inactive 1.1 catalogue candidate are in `scripts/host-responders/athenasec-hostresponders/responder/`. The 1.1 candidate is deliberately separate from the current responder mapping. The supervised preflight accepts `--ipv6-probe-target` once per approved production scope. It checks the running host service's scoped configuration and the live authenticated read-only responder result. The probe creates an observation job and preserves the production hold.
