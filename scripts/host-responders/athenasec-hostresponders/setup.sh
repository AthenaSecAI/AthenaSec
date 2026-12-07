#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'run with sudo';exit 1; }
source_dir=$(dirname "$(realpath -e -- "$0")")
/usr/bin/python3 -IB "$source_dir/host/firewall_server.py" --listen-address >/dev/null
install -d -m 700 /etc/athenasec/secrets/cortex
install -d -m 755 /usr/local/libexec/athenasec
install -m 755 "$(dirname "$0")/host/firewall_server.py" /usr/local/libexec/athenasec/firewall_server.py
TOKEN=/etc/athenasec/secrets/cortex/host-firewall-token
if [[ ! -s $TOKEN ]];then umask 077;openssl rand -hex 32 > "$TOKEN";fi
chmod 600 "$TOKEN"
cat > /etc/systemd/system/athenasec-host-firewall.service <<'EOF'
[Unit]
Description=AthenaSec restricted host firewall API
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/libexec/athenasec/firewall_server.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/athenasec/secrets/cortex
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now athenasec-host-firewall.service
systemctl is-active athenasec-host-firewall.service
printf 'Host helper installed. Existing authorization is retained.\n'
