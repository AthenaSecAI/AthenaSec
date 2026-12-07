#!/usr/bin/env bash
# Fresh installation only, after provisioning PostgreSQL and backend integration credentials.
# The host worker discovers local addresses and route next hops. Publish site-specific
# configurable exclusions in Administrator Protections.
set -euo pipefail
umask 027
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

root=/opt/athenasec
backend="$root/platform/backend"
frontend="$root/platform/frontend"
units="$root/platform/infrastructure/athenasec-services"
config="$backend/.env"
unit_dir=/etc/systemd/system
[[ $EUID == 0 ]] || { printf 'Run this fresh-install step from a private terminal with sudo.\n' >&2; exit 1; }
for service in athenasec-backend athenasec-web; do
    [[ "$(systemctl show -p LoadState --value "$service.service")" == not-found ]]
    [[ ! -e "$unit_dir/$service.service" && ! -L "$unit_dir/$service.service" ]]
done
[[ "$(realpath -- "$(dirname -- "${BASH_SOURCE[0]}")/../../..")" == "$root" ]]
[[ -f "$config" && ! -L "$config" && "$(stat -c %u:%a -- "$config")" == 0:600 ]]
[[ ! -e "$backend/.venv" && ! -e "$frontend/node_modules" ]]
console=/etc/athenasec/console-release.env
[[ ! -e "$console" && ! -L "$console" ]]
owner=$(stat -c %U -- "$root")
[[ "$owner" != root && "$owner" != UNKNOWN ]]
command -v npm >/dev/null
command -v systemd-sysusers >/dev/null
systemd-sysusers "$units/service-identity/athenasec.sysusers.conf"

# Build public application artifacts with the project owner's permissions.
build_as_owner() { runuser -u "$owner" -- /bin/bash -c 'umask 022; exec "$@"' bash "$@"; }
build_as_owner /usr/bin/python3 -m venv "$backend/.venv"
build_as_owner "$backend/.venv/bin/python" -m pip install -r "$backend/requirements.txt"
build_as_owner npm --prefix "$frontend" ci
build_as_owner npm --prefix "$frontend" run build
runuser -u athenasec-web -- test -r "$frontend/dist/index.html"
runuser -u athenasec -- test -x "$backend/.venv/bin/python"

# Let systemd read the private environment file. Alembic executes as the service identity.
systemd-run --wait --collect --pipe --uid=athenasec --gid=athenasec \
    --property="WorkingDirectory=$backend" --property="EnvironmentFile=$config" \
    --setenv=PYTHON_DOTENV_DISABLED=1 --setenv=PYTHONDONTWRITEBYTECODE=1 \
    "$backend/.venv/bin/python" -m alembic upgrade head

# A fresh application instance starts with response dispatch held.
install -d -o root -g root -m 0755 /etc/athenasec "$unit_dir/athenasec-backend.service.d"
install -o root -g root -m 0600 "$units/console-release.env.example" "$console"
printf '[Service]\nEnvironmentFile=%s\n' "$console" > "$unit_dir/athenasec-backend.service.d/99-console-hold.conf"
chmod 0644 "$unit_dir/athenasec-backend.service.d/99-console-hold.conf"
for service in athenasec-backend athenasec-web; do
    install -o root -g root -m 0644 "$units/$service.service" "$unit_dir/$service.service"
done
systemctl daemon-reload
systemctl enable --now athenasec-backend.service athenasec-web.service
for attempt in {1..20}; do
    if curl -fsS --max-time 3 http://127.0.0.1:8010/health >/dev/null &&
       curl -fsS --max-time 3 http://127.0.0.1:5180/ >/dev/null; then
        printf 'Application services healthy. Review scoped response prerequisites before enabling Cortex execution.\n'
        exit 0
    fi
    sleep 1
done
printf 'Application startup did not pass health verification. Inspect the dedicated units.\n' >&2
exit 1
