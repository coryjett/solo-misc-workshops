#!/usr/bin/env bash
# Flow 15 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo backend, token endpoint backend, route, JWT policy and exchange"
apply_echo flow-15
K apply -f "$HERE/flow.yaml"
wait_route flow-15 flow-15
wait_policy flow-15 flow-15-jwt
wait_policy flow-15 flow-15-token-exchange

step "3. Keycloak can do the exchange (a direct call, as the gateway will make it)"
# Client exchange-app signs alice in. Its tokens carry no may_act claim: Keycloak refuses a standard
# exchange of a token that has one (flow 02a's client adds it).
UT="$(kc_token alice exchange-app exchange-app-secret)" || die "no token for alice"
D="$(curl -s -u agw-exchanger:agw-exchanger-secret "$KC_LOCAL/realms/agw/protocol/openid-connect/token" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange --data-urlencode "subject_token=$UT" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token -d audience=downstream-api)"
expect_eq "Keycloak issues an exchanged token" true "$(printf '%s' "$D" | jq -r '.access_token != null' 2>/dev/null)"
printf '%s' "$D" | jq -c 'del(.access_token, .refresh_token)' 2>/dev/null

step "4. No token"
expect_code "no token is refused (401)" 401 "$GW_URL/flow-15/accounts"

step "5. Alice calls; the backend receives the exchanged token"
expect_code "alice is accepted (200)" 200 -H "Authorization: Bearer $UT" "$GW_URL/flow-15/accounts"
R="$(curl -s -H "Authorization: Bearer $UT" "$GW_URL/flow-15/accounts")"
echo "backend saw: $(printf '%s' "$R" | jq -c '.authorization_claims | {aud, azp, sub}')"
expect_match "audience is downstream-api" 'downstream-api' "$(printf '%s' "$R" | jq -c '.authorization_claims.aud')"
expect_eq "authorized party is the gateway's client" agw-exchanger "$(printf '%s' "$R" | jq -r '.authorization_claims.azp // "none"')"
expect_eq "subject is still alice" "$(claims "$UT" | jq -r .sub)" "$(printf '%s' "$R" | jq -r '.authorization_claims.sub // "none"')"
if [ "$(printf '%s' "$R" | jq -r '.headers.authorization')" != "Bearer $UT" ]; then pass "backend did not get alice's original token"; else fail "backend did not get alice's original token"; fi

finish
