#!/usr/bin/env bash
# Flow 18 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT
command -v openssl >/dev/null || die "openssl not found"

step "1. Base: cluster, agentgateway"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "2. Signing key (EC P-256) and its Secret"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/signing-key.pem" 2>/dev/null
openssl pkey -in "$WORK/signing-key.pem" -pubout -out "$WORK/signing-pub.pem"
K create namespace flow-18 --dry-run=client -o yaml | K apply -f - >/dev/null
K -n flow-18 create secret generic flow-18-signing-key --from-file=signingKey="$WORK/signing-key.pem" \
  --dry-run=client -o yaml | K apply -f -

step "3. Echo backend, route and jwtSign policy"
apply_echo flow-18
K apply -f "$HERE/flow.yaml"
wait_route flow-18 flow-18
wait_policy flow-18 flow-18-jwt-sign

step "4. The backend receives a JWT signed by the gateway"
expect_code "request succeeds (200)" 200 "$GW_URL/flow-18/query"
R="$(curl -s -H "Authorization: Bearer client-token-that-is-replaced" "$GW_URL/flow-18/query")"
TOK="$(printf '%s' "$R" | jq -r '.headers.authorization // ""' | sed 's/^Bearer //')"
HDR="$(jwt_header "$TOK")"; CL="$(claims "$TOK")"
echo "header: $HDR"; echo "claims: $CL"
expect_eq "alg and kid" "ES256 flow-18-key" "$(printf '%s' "$HDR" | jq -r '"\(.alg) \(.kid)"')"
expect_eq "configured claims" "agentgateway-flow-18 svc-reporting https://warehouse.example.com" \
  "$(printf '%s' "$CL" | jq -r '"\(.iss) \(.sub) \(.aud)"')"
expect_eq "lifetime is ttl plus the 10 s backdate" 70 "$(printf '%s' "$CL" | jq -r '.exp - .iat')"
expect_match "signature verifies with the public key" "signature OK" "$(python3 "$HERE/verify_es256.py" "$TOK" "$WORK/signing-pub.pem")"

step "5. A fresh token on every request"
sleep 2
TOK2="$(curl -s "$GW_URL/flow-18/query" | jq -r '.headers.authorization // ""' | sed 's/^Bearer //')"
if [ -n "$TOK2" ] && [ "$TOK2" != "$TOK" ]; then pass "second request carries a different token"; else fail "second request carries a different token"; fi

finish
