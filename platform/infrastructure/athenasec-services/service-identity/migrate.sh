#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

if [[ $EUID != 0 ]]; then
    printf 'Run from a private terminal with sudo.\n' >&2
    exit 1
fi

project=/opt/athenasec
backend="$project/platform/backend"
python="$backend/.venv/bin/python"
templates="$project/platform/infrastructure/athenasec-services/service-identity"
units=(athenasec-backend athenasec-web athenasec-containment-expiry athenasec-wazuh-forwarder)
backup=$(mktemp -d /var/backups/athenasec/service-identities.XXXXXX)
printf 'Service configuration backup: %s\n' "$backup"
exec 9>/run/lock/athenasec-service-identities.lock
flock -n 9

[[ -x "$python" && -f /etc/athenasec/console-release.env ]]
[[ "$(systemctl is-active athenasec-backend)" == active ]]
[[ "$(systemctl is-active athenasec-web)" == active ]]
for service in athenasec-containment-expiry athenasec-wazuh-forwarder; do
    [[ "$(systemctl show --value -p ActiveState "$service")" == inactive ]]
done
for unit in "${units[@]}"; do
    systemctl cat "$unit.service" > "$backup/$unit.service"
    target="/etc/systemd/system/$unit.service.d/90-service-identity.conf"
    if [[ -e "$target" || -L "$target" ]]; then
        cmp -- "$templates/$unit.conf" "$target"
    fi
done
getfacl -p "$backend/.env" > "$backup/backend-dotenv.acl"

sysusers=/etc/sysusers.d/athenasec-services.conf
if [[ -e "$sysusers" || -L "$sysusers" ]]; then
    cmp -- "$templates/athenasec.sysusers.conf" "$sysusers"
else
    if [[ ! -d /etc/sysusers.d ]]; then
        install -d -o root -g root -m 0755 /etc/sysusers.d
    fi
    install -o root -g root -m 0644 "$templates/athenasec.sysusers.conf" "$sysusers"
fi
systemd-sysusers "$sysusers"
for account in athenasec athenasec-web; do
    [[ "$(getent passwd "$account" | cut -d: -f7)" == /usr/sbin/nologin ]]
    [[ "$(id -gn "$account")" == "$account" ]]
    [[ "$(id -G "$account" | wc -w)" == 1 ]]
    [[ "$(id -u "$account")" != 0 ]]
    if runuser -u "$account" -- test -r "$backend/.env"; then
        printf 'The service account has direct access to the backend dotenv file.\n' >&2
        exit 1
    fi
done
runuser -u athenasec-web -- test -r "$project/platform/frontend/dist/index.html"
runuser -u athenasec-web -- test -r "$project/platform/frontend/node_modules/vite/bin/vite.js"
# Validate the installed forwarder can load with the system interpreter without running it.
/usr/bin/python3 -I - "$project/scripts/athenasec-wazuh-forwarder.py" <<'PYTHON'
from pathlib import Path
import ast
import sys

source = ast.parse(Path(sys.argv[1]).read_bytes())
imports = {alias.name.split(".")[0] for node in ast.walk(source) if isinstance(node, ast.Import)
           for alias in node.names}
imports.update((node.module or "").split(".")[0] for node in ast.walk(source)
               if isinstance(node, ast.ImportFrom))
if imports - sys.stdlib_module_names:
    raise SystemExit("The installed forwarder has dependencies outside the system Python.")
PYTHON

# Use the same root-read EnvironmentFile order as the installed systemd backend.
env_args=()
while read -r path optional; do
    [[ "$path" == /* && "$path" != *[[:space:]]* ]]
    case "$optional" in
        '(ignore_errors=no)') env_args+=(--property="EnvironmentFile=$path") ;;
        '(ignore_errors=yes)') env_args+=(--property="EnvironmentFile=-$path") ;;
        *) printf 'Unexpected EnvironmentFile setting.\n' >&2; exit 1 ;;
    esac
done < <(systemctl show --value -p EnvironmentFiles athenasec-backend.service |
    sed -E 's/\) /)\n/g')
[[ ${#env_args[@]} -gt 0 ]]

systemd-run --wait --pipe --collect --service-type=exec --unit="athenasec-account-check-$$" \
    --uid=athenasec --gid=athenasec --working-directory="$backend" \
    --setenv=PYTHON_DOTENV_DISABLED=1 --setenv=PYTHONDONTWRITEBYTECODE=1 --setenv=PYTHONNOUSERSITE=1 \
    --setenv=PYTHONPATH="$backend" "${env_args[@]}" "$python" "$templates/verify-account.py"

created=()
rollback() {
    local result=$?
    trap - EXIT
    if (( result != 0 && ${#created[@]} > 0 )); then
        printf 'Activation failed. Restoring the prior unit definitions.\n' >&2
        rm -- "${created[@]}"
        systemctl daemon-reload
        systemctl restart athenasec-backend.service athenasec-web.service
    fi
    exit "$result"
}
trap rollback EXIT
for unit in "${units[@]}"; do
    directory="/etc/systemd/system/$unit.service.d"
    target="$directory/90-service-identity.conf"
    [[ ! -e "$target" ]] || continue
    install -d -m 0755 "$directory"
    install -o root -g root -m 0644 "$templates/$unit.conf" "$target"
    created+=("$target")
done
systemctl daemon-reload
systemctl restart athenasec-backend.service athenasec-web.service
for pair in athenasec-backend:athenasec athenasec-web:athenasec-web; do
    unit="${pair%:*}"
    pid=$(systemctl show --value -p MainPID "$unit")
    [[ "$pid" != 0 && "$(ps -o euid= -p "$pid" | tr -d ' ')" == "$(id -u "${pair#*:}")" ]]
done
curl -fsS --retry 12 --retry-delay 1 --retry-connrefused --max-time 5 http://127.0.0.1:8010/health >/dev/null
curl -fsS --retry 12 --retry-delay 1 --retry-connrefused --max-time 5 http://127.0.0.1:5180/ >/dev/null
curl -fsS --max-time 5 http://127.0.0.1:8010/api/v1/runtime/status |
    /usr/bin/python3 -c 'import json,sys; s=json.load(sys.stdin); assert not s["effective_execution_enabled"] and "console_profile" in s["cortex_execution_restrictions"]'
for service in athenasec-containment-expiry athenasec-wazuh-forwarder; do
    [[ "$(systemctl show --value -p ActiveState "$service")" == inactive ]]
done
if grep -q '^user:ahmed:' "$backup/backend-dotenv.acl"; then
    setfacl -x u:ahmed "$backend/.env"
fi
trap - EXIT
printf 'Backend and web activated as dedicated accounts. Worker activation conditions were preserved.\n'
if ! /usr/bin/python3 "$templates/verify-wazuh-route.py"; then
    printf 'Wazuh delivery authority still requires a separate route review.
' >&2
fi
