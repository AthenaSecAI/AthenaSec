#!/usr/bin/env bash
set -uo pipefail

ROOT=/opt/athenasec
BE="$ROOT/platform/backend"
EP="$ROOT/scripts/host-responders/athenasec-endpoint-responder"
FAIL=0

pass() { echo "PASS: $1"; }
fail() {
  echo "BLOCKER: $1"
  FAIL=$((FAIL+1))
}

echo "===== SERVICE HEALTH ====="

systemctl is-active --quiet athenasec-backend \
  && pass "Backend" || fail "Backend"

curl --noproxy '*' -fsS --max-time 5 \
  http://127.0.0.1:8010/health >/dev/null \
  && pass "Backend HTTP" || fail "Backend HTTP"

systemctl is-active --quiet athenasec-wazuh-forwarder \
  && pass "Wazuh automatic forwarder" || fail "Wazuh automatic forwarder"

for container in \
  cortex \
  misp-docker-misp-core-1 \
  athenasec-test-pg \
  athenasec-endpoint-lab-v2
do
  if test "$(docker inspect "$container" \
    --format '{{.State.Running}}' 2>/dev/null)" = true; then
    pass "$container"
  else
    fail "$container"
  fi
done

echo
echo "===== PRODUCTION RESPONSE REQUIREMENTS ====="

if grep -q 'VALIDATED_NOT_EXECUTED' \
  "$EP/agent_receiver.py"; then
  fail "Endpoint executes no real action"
else
  echo "CHECK: Endpoint execution still requires live verification"
fi

if grep -Rq 'issue_endpoint_authorization(' \
  "$BE/app/services/response" \
  "$BE/app/services/execution" 2>/dev/null; then
  pass "Endpoint authorization referenced by response path"
else
  fail "Endpoint authorization not wired into response path"
fi

if test -s /etc/athenasec/secrets/endpoint/signing-key; then
  pass "Backend signing key exists"
else
  fail "Backend signing key unavailable"
fi

for file in signing-key agent-id; do
  if docker exec athenasec-endpoint-lab-v2 \
    test -s "/etc/athenasec/secrets/endpoint/$file" \
    2>/dev/null; then
    pass "Endpoint $file"
  else
    fail "Endpoint $file unavailable"
  fi
done

echo
echo "===== POSTGRESQL REACHABILITY ====="

if docker exec athenasec-test-pg \
  pg_isready -q 2>/dev/null; then
  pass "PostgreSQL accepting connections"
else
  fail "PostgreSQL readiness"
fi

echo
echo "===== EXECUTION SAFETY ====="

if grep -Eq \
  '^[[:space:]]*AUTONOMOUS_RESPONSE_ENABLED=false[[:space:]]*$' \
  "$BE/.env"; then
  pass "Unverified execution remains disabled"
else
  fail "Kill switch is not confirmed disabled"
fi

echo
echo "===== FINAL STATUS ====="

echo "Outstanding readiness blockers: $FAIL"

if test "$FAIL" -eq 0; then
  echo "Static readiness checks passed."
  echo "Live end-to-end execution verification still required."
else
  echo "NOT READY for automatic production-style containment."
fi

exit "$((FAIL > 0))"
