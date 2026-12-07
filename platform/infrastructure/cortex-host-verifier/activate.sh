#!/usr/bin/env bash
# Refresh the reviewed host helper while retaining the IPv4-only production profile.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 ]] || { printf 'Local sudo authentication is required.\n' >&2; exit 1; }

unit=athenasec-host-firewall.service
installed=/usr/local/libexec/athenasec/firewall_server.py
candidate=/opt/athenasec/platform/infrastructure/cortex-host-verifier/firewall_server.py
source_copy=/opt/athenasec/scripts/host-responders/athenasec-hostresponders/host/firewall_server.py
reviewed=ac091cbabd94e85f0715498cd70372b29ffc5e5e82673856df41fd4ac1ed9aad
previous=f6471bdda1b33ca550f77cbcb28275f4602d9a8a54bd9edfdc0effb895cc0ea4
legacy=0a6d66fe59b551d42756f326903152b0498e15f0a41891ee09a2c73aab5a67cd
digest() { sha256sum -- "$1" | cut -d' ' -f1; }

console_hold() {
    [[ -f /etc/athenasec/console-release.env ]]
    [[ "$(systemctl show -p ActiveState --value athenasec-containment-expiry.service)" == inactive ]]
    curl -fsS --max-time 5 http://127.0.0.1:8010/api/v1/runtime/status |
        python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["response_mode"]=="SUPERVISED" and not s["effective_execution_enabled"] and "console_profile" in s["cortex_execution_restrictions"]'
}

guard_unit() {
    [[ "$(systemctl show -p ExecStart --value "$unit")" == *'argv[]=/usr/bin/python3 /usr/local/libexec/athenasec/firewall_server.py ;'* ]]
    # Reject unreviewed unit overrides, including newly added IPv6 scopes.
    [[ -z "$(systemctl show -p EnvironmentFiles -p DropInPaths --value "$unit" | tr -d '[:space:]')" ]]
    if systemctl show -p Environment --value "$unit" | grep -q ATHENASEC_HOST_IPV6_SCOPES; then
        printf 'An IPv6 service override needs separate review.\n' >&2
        return 1
    fi
    manager_environment=$(systemctl show-environment) || return 1
    ! grep -q '^ATHENASEC_HOST_IPV6_SCOPES=' <<<"$manager_environment"
}

check_read_only_route() {
    nft list set ip athenasec blocked_ips >/dev/null
    nft list chain ip athenasec input | grep -F 'ip saddr @blocked_ips drop' >/dev/null
    address=$(python3 -IB "$candidate" --listen-address)
    python3 - "$address" <<'PY'
import json
import sys
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

token = Path("/etc/athenasec/secrets/cortex/host-firewall-token").read_text().strip()
target = "192.0.2.100"
request = Request(
    f"http://{sys.argv[1]}:18765/verify_block_ip",
    data=json.dumps({"target": target}).encode(),
    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
)
with build_opener(ProxyHandler({})).open(request, timeout=5) as response:
    report = json.load(response)
assert report["success"] is True and report["operations"] == []
assert report["full"]["target"] == target and isinstance(report["full"]["blocked"], bool)
PY
}

console_hold
guard_unit
[[ -f "$installed" && ! -L "$installed" && "$(stat -c %u "$installed")" == 0 ]]
[[ "$(digest "$candidate")" == "$reviewed" ]] && cmp -s -- "$candidate" "$source_copy"
current=$(digest "$installed")
[[ "$current" == "$reviewed" || "$current" == "$previous" || "$current" == "$legacy" ]]
systemctl is-active --quiet "$unit"
check_read_only_route
if [[ "$current" == "$reviewed" ]]; then
    printf 'The reviewed host helper is already installed. Console and expiry holds verified.\n'
    exit
fi

backup=$(mktemp -d /var/backups/athenasec/cortex-host-verifier.XXXXXX)
cp -a -- "$installed" "$backup/firewall_server.py"
cmp -s -- "$installed" "$backup/firewall_server.py"
printf 'Protected host verifier backup: %s\n' "$backup"
temp=$(mktemp /usr/local/libexec/athenasec/.firewall_server.XXXXXX)
changed=0
cleanup() {
    result=$?
    rm -f -- "$temp"
    if (( result && changed )); then
        printf 'Host verification failed. Restoring the previous helper.\n' >&2
        install -m 0755 "$backup/firewall_server.py" "$temp"
        mv -f -- "$temp" "$installed"
        systemctl restart "$unit"
    fi
}
trap cleanup EXIT
install -o root -g root -m 0755 "$candidate" "$temp"
[[ "$(digest "$temp")" == "$reviewed" && "$(digest "$installed")" == "$current" ]]
mv -f -- "$temp" "$installed"
changed=1
systemctl restart "$unit"
systemctl is-active --quiet "$unit"
guard_unit
check_read_only_route
console_hold
printf 'Host helper refreshed. IPv6 activation and supervised release remain held.\n'
