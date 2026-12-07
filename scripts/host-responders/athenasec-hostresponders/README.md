# AthenaSec host IPv4 responders

The host responder manages the dedicated IPv4 nftables set on the host ingress path. It is bound to the Docker bridge and uses a service token. The installed target rules exclude protected ranges and non-global IPv4 addresses apart from the existing topology-checked benchmark exception.

Verification lists the named set and checks exact IP membership. It leaves the set and chain untouched. An unavailable, missing, malformed or unsupported set produces an error. Block and unblock success require the requested resulting membership. The backend waits for a successful Cortex job report and requests independent verification before recording containment or restoration.

The responder package can be tested without a host firewall by running its HTTP verification tests with a fixture-backed nftables interface. The TEST-NET-1 target can be observed in the fixture and the production responder still denies a block for that target. A genuine synthetic enforcement test requires a separate authorized enforcement point, Cortex organization and disposable response database. Backend and expiry settings must identify that same enforcement point.

For the known installed service, activate the reviewed verifier with `sudo /usr/bin/bash /opt/athenasec/platform/infrastructure/cortex-host-verifier/activate.sh`. The script requires the existing console hold, checks the named set and chain, verifies the installed source revision, and takes a protected backup. It restarts only the host firewall responder. The expiry condition and backend service remain in place.

The source worker accepts native IPv6 addresses. The host still denies IPv6 by default. An approved IPv6 host profile must configure explicit `ATHENASEC_HOST_IPV6_SCOPES`, protect local addresses and publish corresponding backend scopes. A release must select the IPv6-capable worker build for block, verify and unblock. The existing production image and responder registrations remain in service.
