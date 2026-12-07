#!/usr/bin/env bash
# End-to-end test: an attack on this server -> Wazuh alert -> AthenaSec backend ->
# AI agent investigation -> case -> proposed response -> policy / approval -> action.
#
# The agent knows two attack types: brute force and privilege misuse.
#
#   bash test-agent-pipeline.sh                  # brute force, real path: failed SSH logins, Wazuh detects them
#   bash test-agent-pipeline.sh --misuse         # privilege misuse, real path: 3 wrong sudo passwords
#   bash test-agent-pipeline.sh --direct         # brute force, skips Wazuh: test alert straight to the backend
#   bash test-agent-pipeline.sh --direct-misuse  # privilege misuse, skips Wazuh
#
# Run as ahmed. It reads the database address and the ingest key from backend/.env
# and never prints them. It only adds the test alert; it changes no settings.

set -uo pipefail

P="${ATHENASEC_PLATFORM:-/opt/athenasec/platform}"
ENV="$P/backend/.env"
PORT="${ATHENASEC_API_PORT:-8010}"
WAIT="${WAIT_SECONDS:-180}"
MODE="${1:---bruteforce}"

ok()   { printf '  \033[32mOK\033[0m    %s\n' "$*"; }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; }
info() { printf '        %s\n' "$*"; }
head1(){ printf '\n\033[1m%s\033[0m\n' "$*"; }

[ -f "$ENV" ] || { echo "No $ENV"; exit 1; }
DB="$(grep -E '^ATHENASEC_DATABASE_URL=' "$ENV" | cut -d= -f2-)"
[ -n "$DB" ] || { echo "ATHENASEC_DATABASE_URL is not set in $ENV"; exit 1; }
q() { psql "$DB" -XAtq -v ON_ERROR_STOP=1 -c "$1" 2>/dev/null; }
q "select 1" >/dev/null || { echo "Cannot reach the database with the address in .env"; exit 1; }

count() { q "select count(*) from $1"; }
TABLES="incident_alerts incidents investigations incident_cases proposed_actions incident_policy_decisions approval_requests response_actions"
declare -A BEFORE
for t in $TABLES; do BEFORE[$t]="$(count "$t")"; done

head1 "0. Before"
systemctl is-active --quiet athenasec-backend && ok "backend running" || bad "backend is not running: sudo systemctl start athenasec-backend"
curl -sf "http://127.0.0.1:$PORT/health" >/dev/null && ok "backend answers on port $PORT" || bad "backend does not answer on port $PORT (set ATHENASEC_API_PORT)"
systemctl is-active --quiet ollama && ok "Ollama running" || bad "Ollama is not running: sudo systemctl start ollama"

head1 "1. Sending the attack ($MODE)"
send_direct() {  # rule-id level description groups-json full_log data-json decoder-json
  KEY="$(grep -E '^ATHENASEC_WAZUH_INGEST_KEY=' "$ENV" | cut -d= -f2-)"
  ID="WZ-TEST-$(date +%s)"
  NOW="$(date -u +%Y-%m-%dT%H:%M:%S+00:00)"
  BODY='{"timestamp":"'"$NOW"'","rule":{"level":'"$2"',"description":"'"$3"'","id":"'"$1"'","groups":'"$4"'},"agent":{"id":"000","name":"athenasec"},"id":"'"$ID"'","full_log":"'"$5"'","data":'"$6"',"decoder":'"$7"',"location":"/var/log/auth.log"}'
  CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time "$WAIT" -X POST \
    "http://127.0.0.1:$PORT/api/v1/integrations/wazuh/alerts" \
    -H 'content-type: application/json' -H "x-athenasec-integration-key: $KEY" -d "$BODY")"
  unset KEY
  [ "$CODE" = 200 ] && ok "backend accepted test alert $ID (HTTP 200)" \
    || bad "backend answered HTTP $CODE (401 = wrong key, 503 = key missing or Ollama down, 500 = the AI answer could not be read: see the backend log)"
}

case "$MODE" in
  --direct|--direct-bruteforce)
    send_direct 5712 10 "sshd: brute force trying to get access to the system. Non existent user." \
      '["syslog","sshd","authentication_failures"]' \
      "Failed password for invalid user nosuchuser from 203.0.113.77 port 51234 ssh2" \
      '{"srcip":"203.0.113.77","dstuser":"nosuchuser","srcport":"51234","dstport":"22"}' \
      '{"name":"sshd","parent":"sshd"}' ;;
  --direct-misuse)
    send_direct 5401 10 "Three failed attempts to run sudo" '["syslog","sudo"]' \
      "sudo: athtest : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/athtest ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow" \
      '{"srcuser":"athtest","dstuser":"root","command":"/usr/bin/cat /etc/shadow"}' \
      '{"name":"sudo","parent":"sudo"}' ;;
  --misuse)
    if grep -qs pam_faillock /etc/pam.d/common-auth; then
      bad "this server locks accounts after failed sudo passwords (pam_faillock): use --direct-misuse instead"; exit 1
    fi
    info "3 wrong sudo passwords as $(id -un) (Wazuh: 'Three failed attempts to run sudo')..."
    sudo -k
    printf 'wrong-1\nwrong-2\nwrong-3\n' | sudo -S -k -p '' true >/dev/null 2>&1
    ok "attempt sent; waiting for Wazuh -> AthenaSec (up to ${WAIT}s)"
    info "(the script will ask for your real sudo password later only if it needs the Wazuh log)" ;;
  ""|wazuh|--bruteforce)
    info "12 failed SSH logins as 'nosuchuser' from this server (Wazuh: SSH brute force)..."
    for i in $(seq 1 12); do
      ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          -o ConnectTimeout=3 nosuchuser@127.0.0.1 true >/dev/null 2>&1
    done
    ok "attack sent; waiting for Wazuh -> AthenaSec (up to ${WAIT}s, the AI takes ~15-60s)" ;;
  *)
    echo "Unknown mode $MODE. Use: --bruteforce | --misuse | --direct | --direct-misuse"; exit 1 ;;
esac

head1 "2. Waiting for the alert to reach AthenaSec"
NEW_ALERT=""
for i in $(seq 1 "$((WAIT / 5))"); do
  [ "$(count incident_alerts)" -gt "${BEFORE[incident_alerts]}" ] && break
  sleep 5
done
if [ "$(count incident_alerts)" -gt "${BEFORE[incident_alerts]}" ]; then
  NEW_ALERT="$(q "select alert_id from incident_alerts order by observed_at desc limit 1")"
  ok "new alert stored: $NEW_ALERT"
else
  bad "no new alert reached AthenaSec in ${WAIT}s"
  info "Wazuh forwarder log (last lines):"
  sudo tail -n 5 /var/ossec/logs/integrations.log 2>/dev/null | sed 's/^/        /'
  info "Wazuh alerts for rule 5712 in the last minutes:"
  sudo grep -c '"id":"5712"' /var/ossec/logs/alerts/alerts.json 2>/dev/null | sed 's/^/        total 5712 alerts in alerts.json: /'
  info "Backend log: sudo journalctl -u athenasec-backend -n 30 --no-pager"
  exit 1
fi

head1 "3. What the agent did"
sleep 3
for t in $TABLES; do
  AFTER="$(count "$t")"; DIFF=$((AFTER - BEFORE[$t]))
  printf '        %-28s %+d\n' "$t" "$DIFF"
done

INC="$(q "select incident_id from incident_alerts where alert_id='$NEW_ALERT'")"
info ""
info "Alert:      $(q "select payload::jsonb->>'event_text' from incident_alerts where alert_id='$NEW_ALERT'" | cut -c1-110)"
info "Incident:   $INC"

INV="$(q "select payload::jsonb->'analysis'->>'classification' || ' | confidence ' || (payload::jsonb->'analysis'->>'confidence') || ' | status ' || (payload::jsonb->>'status')
          from investigations where alert_id='$NEW_ALERT'")"
if [ -n "$INV" ]; then
  ok "AI investigation: $INV"
  ML="$(q "select (payload::jsonb->'ml_prediction'->>'classification') || ' (' || round((payload::jsonb->'ml_prediction'->>'confidence')::numeric, 2) || ')' from investigations where alert_id='$NEW_ALERT'")"
  [ -n "$ML" ] && info "ML model:   $ML"
  info "Summary:    $(q "select payload::jsonb->'analysis'->>'summary' from investigations where alert_id='$NEW_ALERT'" | cut -c1-200)"
else
  info "No investigation stored for this alert. Either it was a Wazuh manager event (skipped on purpose) or the AI step failed: sudo journalctl -u athenasec-backend -n 40 --no-pager"
fi

CASE="$(q "select case_id || ' (' || status || ')' from incident_cases where incident_id='$INC' order by created_at desc limit 1")"
[ -n "$CASE" ] && ok "case: $CASE" || info "no case for this incident (low risk alerts may not open one)"

ACTIONS="$(q "select string_agg((payload::jsonb->>'action_type') || ' ' || (payload::jsonb->>'target'), ', ')
              from proposed_actions where incident_id='$INC'")"
[ -n "$ACTIONS" ] && ok "proposed response: $ACTIONS" || info "no response action proposed"

POLICY="$(q "select string_agg(outcome, ', ') from incident_policy_decisions where incident_id='$INC'")"
[ -n "$POLICY" ] && ok "policy decision: $POLICY" || info "no policy decision"

APPROVAL="$(q "select string_agg(approval_id || ' ' || status, ', ') from approval_requests where incident_id='$INC'")"
[ -n "$APPROVAL" ] && ok "approval request: $APPROVAL  (approve/reject it on the Approvals page)" || info "no approval request"

EXEC="$(q "select string_agg(response_action_id || ' ' || status, ', ') from response_actions where incident_id='$INC'")"
if [ -n "$EXEC" ]; then ok "action executed via Cortex: $EXEC"
else info "no action executed (expected: Cortex execution is OFF, AUTONOMOUS_RESPONSE_ENABLED=false)"; fi

head1 "4. See it on the website"
info "http://100.92.246.34:5180  ->  Alerts ($NEW_ALERT), Cases, Approvals, Responses"
