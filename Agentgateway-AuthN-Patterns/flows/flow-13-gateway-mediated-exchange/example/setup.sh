#!/usr/bin/env bash
# Flow 13 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway with the STS, Keycloak"
"$COMMON_DIR/setup-base.sh" --sts || die "base setup failed"
pf_gateway; pf_keycloak
pf sts agentgateway-system svc/enterprise-agentgateway 7777:7777

step "2. Echo API, backend, route, JWT policy and exchange"
apply_echo flow-13
K apply -f "$HERE/flow.yaml"
wait_route flow-13 flow-13
wait_policy flow-13 flow-13-jwt
wait_policy flow-13 flow-13-exchange

step "3. No token"
expect_code "no token is refused (401)" 401 "$GW_URL/flow-13/orders"

step "4. Alice calls with her Keycloak token; the API receives an STS token"
UT="$(kc_token alice)" || die "no token for alice"
expect_code "alice is accepted (200)" 200 -H "Authorization: Bearer $UT" "$GW_URL/flow-13/orders"
R="$(curl -s -H "Authorization: Bearer $UT" "$GW_URL/flow-13/orders")"
echo "API saw: $(printf '%s' "$R" | jq -c '.authorization_claims | {iss, sub}')"
expect_eq "client sent a Keycloak token" "$KC_ISSUER" "$(claims "$UT" | jq -r .iss)"
expect_eq "API received an STS token" "$STS_ISSUER" "$(printf '%s' "$R" | jq -r '.authorization_claims.iss // "none"')"
expect_eq "for the same user" "$(claims "$UT" | jq -r .sub)" "$(printf '%s' "$R" | jq -r '.authorization_claims.sub // "none"')"

step "5. The API can verify the token with the STS public keys"
J="$(curl -s http://localhost:7777/.well-known/jwks.json)"
KID="$(jwt_header "$(printf '%s' "$R" | jq -r '.headers.authorization' | sed 's/^Bearer //')" | jq -r .kid)"
expect_match "token's kid is published in the STS JWKS" "\"$KID\"" "$(printf '%s' "$J" | jq -c '[.keys[].kid]')"

finish
