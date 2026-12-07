#!/usr/bin/env bash
# Connect the AthenaSec backend to Ollama, Wazuh, MISP and Cortex on this server,
# test each one, and write the working settings into backend/.env.
#
#   bash connect-tools.sh            # test + write settings + restart the backend
#   bash connect-tools.sh --check    # only test, change nothing
#
# Run as ahmed (it asks for sudo to read Daniel's secrets in /etc/athenasec/secrets).
# Secrets are never printed. .env is backed up first. Cortex execution stays off.

set -uo pipefail

P="${ATHENASEC_PLATFORM:-/opt/athenasec/platform}"
ENV="$P/backend/.env"
CERTS="$P/backend/certs"
PY="${ATHENASEC_PYTHON:-$HOME/athvenv/bin/python}"
SECRETS=/etc/athenasec/secrets
CHECK_ONLY=false; [ "${1:-}" = "--check" ] && CHECK_ONLY=true

ok()   { printf '  \033[32mOK\033[0m    %s\n' "$*"; }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; }
skip() { printf '  \033[33mSKIP\033[0m  %s\n' "$*"; }
head1() { printf '\n\033[1m%s\033[0m\n' "$*"; }

[ -f "$ENV" ] || { echo "No $ENV. Set ATHENASEC_PLATFORM to the project folder."; exit 1; }
[ -x "$PY" ] || { echo "No Python at $PY. Set ATHENASEC_PYTHON."; exit 1; }
sudo -v || exit 1
mkdir -p "$CERTS"

declare -A NEW   # settings to write

secret() {  # first non-empty line of a root-only secret file, or nothing
  sudo test -f "$SECRETS/$1" && sudo awk 'NF{print; exit}' "$SECRETS/$1" | tr -d '\r\n'
}

# https_check URL CAFILE HEADER-NAME HEADER-VALUE -> prints "tls:<ok|fail:msg> http:<code>"
https_check() {
  URL="$1" CAFILE="$2" HNAME="$3" HVALUE="$4" "$PY" -I - <<'PYEOF'
import os, ssl, urllib.request, urllib.error
url, cafile = os.environ["URL"], os.environ["CAFILE"]
ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl._create_unverified_context()
req = urllib.request.Request(url, headers={"Accept": "application/json"})
if os.environ.get("HNAME"):
    req.add_header(os.environ["HNAME"], os.environ["HVALUE"])
try:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    with opener.open(req, timeout=10) as r:
        print(f"tls:ok http:{r.status}")
except urllib.error.HTTPError as e:
    print(f"tls:ok http:{e.code}")
except urllib.error.URLError as e:
    if isinstance(e.reason, ssl.SSLError):
        print(f"tls:fail:{getattr(e.reason, 'verify_message', None) or e.reason} http:0")
    else:
        print(f"tls:ok http:0 err:{e.reason}")
except ssl.SSLError as e:
    print(f"tls:fail:{getattr(e, 'verify_message', None) or e} http:0")
except Exception as e:
    print(f"tls:ok http:0 err:{e}")
PYEOF
}

save_cert() {  # host:port servername outfile
  echo | openssl s_client -connect "$1" -servername "$2" 2>/dev/null | openssl x509 -outform PEM > "$3" 2>/dev/null
  [ -s "$3" ]
}

# ---------------------------------------------------------------- Ollama
head1 "1. Ollama (AI model)"
OLLAMA="$(grep -E '^OLLAMA_BASE_URL=' "$ENV" | cut -d= -f2-)"; OLLAMA="${OLLAMA:-http://localhost:11434}"
if curl -sf "$OLLAMA/api/tags" | grep -q "qwen3:4b"; then ok "Ollama answers at $OLLAMA and has qwen3:4b"
elif curl -sf "$OLLAMA/api/tags" >/dev/null; then bad "Ollama answers but qwen3:4b is missing: run  ollama pull qwen3:4b"
else bad "Ollama does not answer at $OLLAMA: run  sudo systemctl restart ollama"; fi

# ---------------------------------------------------------------- Wazuh alerts
head1 "2. Wazuh alerts -> AthenaSec"
if sudo test -x /var/ossec/integrations/custom-athenasec && sudo grep -q "custom-athenasec" /var/ossec/etc/ossec.conf; then
  ok "forwarder installed and listed in ossec.conf"
  CONF_KEY="$(sudo awk '/<name>custom-athenasec<\/name>/{f=1} f&&/<api_key>/{gsub(/.*<api_key>|<\/api_key>.*/,""); print; exit}' /var/ossec/etc/ossec.conf)"
  ENV_KEY="$(grep -E '^ATHENASEC_WAZUH_INGEST_KEY=' "$ENV" | cut -d= -f2-)"
  if [ -n "$ENV_KEY" ] && [ "$CONF_KEY" = "$ENV_KEY" ]; then ok "ingest key in ossec.conf matches backend .env"
  else bad "ingest key in ossec.conf does NOT match ATHENASEC_WAZUH_INGEST_KEY in .env (alerts get 401/503)"; fi
  LAST="$(sudo grep -i athenasec /var/ossec/logs/integrations.log 2>/dev/null | tail -1)"
  [ -n "$LAST" ] && echo "        last forwarder log line: ${LAST:0:160}"
else
  bad "forwarder not installed: SERVER_RUNBOOK.md section 5"
fi

# ---------------------------------------------------------------- Wazuh indexer
head1 "3. Wazuh indexer (evidence for the agent)"
CRED="$SECRETS/wazuh/indexer-reader-credential"
if sudo test -f "$CRED"; then
  sudo install -o "$(id -un)" -g "$(id -gn)" -m 644 /etc/wazuh-indexer/certs/root-ca.pem "$CERTS/wazuh-root-ca.pem"
  IUSER="$(sudo sed -n 1p "$CRED" | tr -d '\r\n')"; IPASS="$(sudo sed -n 2p "$CRED" | tr -d '\r\n')"
  CODE="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CERTS/wazuh-root-ca.pem" -u "$IUSER:$IPASS" https://127.0.0.1:9200/_cluster/health)"
  if [ "$CODE" = 200 ]; then
    ok "indexer login works (user $IUSER)"
    NEW[ATHENASEC_EVIDENCE_PROVIDER]=wazuh
    NEW[WAZUH_INDEXER_URL]=https://127.0.0.1:9200
    NEW[WAZUH_INDEXER_USERNAME]="$IUSER"; NEW[WAZUH_INDEXER_PASSWORD]="$IPASS"
    NEW[WAZUH_INDEXER_CA_BUNDLE]="$CERTS/wazuh-root-ca.pem"; NEW[WAZUH_VERIFY_SSL]=true
    TLS="$(https_check https://127.0.0.1:9200 "$CERTS/wazuh-root-ca.pem" "" "")"
    if [[ "$TLS" == tls:fail* ]]; then NEW[WAZUH_INDEXER_TLS_LEGACY_CA_COMPAT]=true; echo "        Wazuh demo CA needs legacy mode: WAZUH_INDEXER_TLS_LEGACY_CA_COMPAT=true"; fi
  else
    bad "indexer refused the login (HTTP $CODE): ask Daniel to check user $IUSER"
  fi
  unset IPASS
else
  skip "no $CRED yet: ask Daniel for the read-only indexer user (agent keeps mock evidence)"
fi

# ---------------------------------------------------------------- MISP / Cortex
connect_https() {  # PREFIX NAME PORT CHECKPATH KEYFILE AUTHSTYLE
  local prefix="$1" name="$2" port="$3" path="$4" keyfile="$5" style="$6"
  local key; key="$(secret "$keyfile")"
  if [ -z "$key" ]; then skip "$name: no key in $SECRETS/$keyfile"; return; fi
  if ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then bad "$name: nothing listening on port $port (is Daniel's $name running?)"; return; fi

  local pem="$CERTS/${name,,}.pem" url="" tlsmode="" res="" code="" hv cn
  save_cert "127.0.0.1:$port" localhost "$pem" || { bad "$name: could not read its certificate"; return; }
  [ "$style" = bearer ] && hv="Bearer $key" || hv="$key"
  # Name the certificate is issued for (SAN, else CN)
  cn="$(openssl x509 -in "$pem" -noout -ext subjectAltName -subject 2>/dev/null | grep -oE 'DNS:[^, ]+|CN ?= ?[^,/]+' | head -1 | sed -E 's/^DNS://; s/^CN ?= ?//')"

  # Try, in order: certificate name + trusted cert, localhost + trusted cert, localhost unchecked
  local tries=()
  if [ -n "$cn" ] && [ "$cn" != localhost ] && getent hosts "$cn" >/dev/null; then tries+=("https://$cn:$port|ca"); fi
  tries+=("https://localhost:$port|ca" "https://localhost:$port|insecure")
  for t in "${tries[@]}"; do
    url="${t%|*}"; tlsmode="${t#*|}"
    if [ "$tlsmode" = ca ]; then res="$(https_check "$url$path" "$pem" Authorization "$hv")"
    else res="$(https_check "$url$path" "" Authorization "$hv")"; fi
    code="$(sed -E 's/.*http:([0-9]+).*/\1/' <<<"$res")"
    [ "$code" = 200 ] || [ "$code" = 401 ] || [ "$code" = 403 ] && break
  done
  unset key

  if [ "$code" = 200 ]; then
    if [ "$tlsmode" = ca ]; then ok "$name answers at $url, key accepted, certificate trusted ($pem)"
      NEW[${prefix}_CA_BUNDLE]="$pem"; NEW[${prefix}_VERIFY_SSL]=true
    else ok "$name answers at $url, key accepted (self-signed certificate not checked; localhost only)"
      NEW[${prefix}_CA_BUNDLE]=""; NEW[${prefix}_VERIFY_SSL]=false
    fi
    NEW[${prefix}_URL]="$url"; NEW[${prefix}_API_KEY]="$(secret "$keyfile")"
  elif [ "$code" = 401 ] || [ "$code" = 403 ]; then bad "$name answers but refused the key (HTTP $code): ask Daniel"
  else bad "$name at $url: HTTP $code ($res)"; fi
}

head1 "4. MISP (threat intelligence)"
connect_https MISP MISP 9445 /servers/getVersion misp/athenasec-service-auth-key plain

head1 "5. Cortex (response actions — execution stays OFF)"
connect_https CORTEX Cortex 9444 /api/user/current cortex/athenasec-service-api-key bearer
NEW[AUTONOMOUS_RESPONSE_ENABLED]=false

# ---------------------------------------------------------------- write
head1 "6. Settings"
if $CHECK_ONLY; then echo "  --check: nothing written. Would set: ${!NEW[*]}"; exit 0; fi

cp -p "$ENV" "$HOME/.athenasec.env.before-connect-$(date +%Y%m%d-%H%M%S)"
TMP="$(mktemp)"; cp -p "$ENV" "$TMP"
for k in "${!NEW[@]}"; do
  grep -v -E "^$k=" "$TMP" > "$TMP.n"; cat "$TMP.n" > "$TMP"; rm -f "$TMP.n"
  printf '%s=%s\n' "$k" "${NEW[$k]}" >> "$TMP"
done
cat "$TMP" > "$ENV"; rm -f "$TMP"; chmod 600 "$ENV"
cp -p "$ENV" "$HOME/.athenasec.env.backup"
echo "  wrote: ${!NEW[*]}"
echo "  old .env saved as ~/.athenasec.env.before-connect-*"

sudo systemctl restart athenasec-backend
sleep 5
if systemctl is-active --quiet athenasec-backend; then ok "backend restarted"
else bad "backend did not start: journalctl -u athenasec-backend -n 40 --no-pager"; fi
echo
echo "Now open the website -> System Health. Each tool shows Up / Down / Not configured."
