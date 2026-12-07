#!/usr/bin/bash
# Install the endpoint receiver files after review of the proposed enrollment.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

[[ $EUID == 0 && $# == 2 ]] || { echo 'Run as root with a root-owned enrollment JSON and signing key.' >&2; exit 2; }
source_dir=$(dirname -- "$(realpath -e -- "$0")")
config=$1
key=$2
lib=/usr/local/libexec/athenasec/enrolled-process
receiver=/var/ossec/active-response/bin/athenasec-enrolled-process
secrets=/etc/athenasec/secrets/endpoint
state=/var/lib/athenasec/endpoint/production-process
recovery_state=/var/lib/athenasec/endpoint/enrolled-recovery
recovery_service=/etc/systemd/system/athenasec-enrolled-recovery.service
recovery_timer=/etc/systemd/system/athenasec-enrolled-recovery.timer

[[ -d /var/ossec/active-response/bin && ! -L /var/ossec/active-response/bin ]]
[[ -f $source_dir/action_auth.py && -f $source_dir/enrolled_process.py && -f $source_dir/enrolled_process_receiver.py ]]
recovery_needed=$(/usr/bin/python3 -I -B - "$source_dir" "$config" "$key" <<'PY'
import json
import os
import signal
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from enrolled_process_receiver import enrollment, private_file

profile = enrollment(json.loads(private_file(Path(sys.argv[2]), 8192)))
from policy_authority_client import policy_url
policy_url(profile.get("policy_authority_url"))
if not 32 <= len(private_file(Path(sys.argv[3]), 4096).strip()) <= 4096:
    sys.exit("Invalid signing key length")
if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
    sys.exit("Kernel and Python pidfd support are required")
fd = os.pidfd_open(os.getpid())
os.close(fd)
lock_enabled = "lock_account" in profile.get("local_accounts", {}).get("allowed_operations", [])
print(int(bool(profile.get("host_isolation") or profile.get("session_accounts") or lock_enabled)))
PY
)
if [[ $recovery_needed == 1 ]]; then
    for dest in "$recovery_state" "$recovery_service" "$recovery_timer"; do
        [[ ! -e $dest && ! -L $dest ]] || { echo "Existing recovery path: $dest" >&2; exit 1; }
    done
    [[ -f $source_dir/athenasec-enrolled-recovery.service && -f $source_dir/athenasec-enrolled-recovery.timer ]]
fi

# Keep existing lab registrations and production enrollment history intact.
for dest in "$lib" "$receiver" "$secrets/production-process.json" "$secrets/production-process.key" "$state"; do
    [[ ! -e $dest && ! -L $dest ]] || { echo "Existing enrollment path: $dest" >&2; exit 1; }
done
if [[ -e $secrets || -L $secrets ]]; then
    [[ -d $secrets && ! -L $secrets && $(stat -c '%u:%g:%a' -- "$secrets") == '0:0:700' ]] ||
        { echo 'Existing endpoint secrets directory is outside the supported private layout.' >&2; exit 1; }
else
    install -d -o root -g root -m 0700 "$secrets"
fi
install -d -o root -g root -m 0700 "$lib" "$state"
install -o root -g root -m 0600 /dev/null "$state/wazuh-process-receipts.jsonl"
for file in action_auth.py enrolled_process.py enrolled_process_receiver.py enrolled_file_actions.py enrolled_quarantine.py enrolled_timed_actions.py enrolled_session.py enrolled_isolation.py enrolled_recovery_worker.py enrolled_timed_recovery.py enrolled_local_account.py enrolled_account_actions.py enrolled_collection.py policy_authority_client.py; do
    install -o root -g root -m 0600 -- "$source_dir/$file" "$lib/$file"
done
install -o root -g root -m 0600 -- "$config" "$secrets/production-process.json"
install -o root -g root -m 0600 -- "$key" "$secrets/production-process.key"
temp=$(mktemp /var/ossec/active-response/bin/.athenasec-process.XXXXXXXX)
trap 'rm -f -- "$temp"' EXIT
cat > "$temp" <<'LAUNCH'
#!/usr/bin/bash
exec /usr/bin/python3 -E -s -B /usr/local/libexec/athenasec/enrolled-process/enrolled_process_receiver.py
LAUNCH
chown root:root "$temp"
chmod 0750 "$temp"
if [[ $recovery_needed == 1 ]]; then
    install -d -o root -g root -m 0700 "$recovery_state"
    install -o root -g root -m 0644 -- "$source_dir/athenasec-enrolled-recovery.service" "$recovery_service"
    install -o root -g root -m 0644 -- "$source_dir/athenasec-enrolled-recovery.timer" "$recovery_timer"
    /usr/bin/systemctl daemon-reload
    /usr/bin/systemctl enable --now athenasec-enrolled-recovery.timer
    /usr/bin/systemctl is-active --quiet athenasec-enrolled-recovery.timer
fi
mv -T -- "$temp" "$receiver"
echo 'Endpoint process receiver installed. Scoped Wazuh and Cortex registration remains separate.'
