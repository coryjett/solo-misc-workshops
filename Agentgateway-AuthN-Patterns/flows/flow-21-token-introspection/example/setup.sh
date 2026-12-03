#!/usr/bin/env bash
# Flow 21 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway (with its ext-auth service), Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo backend, AuthConfig, route and policy"
apply_echo flow-21
K apply -f "$HERE/flow.yaml"
wait_route flow-21 flow-21
wait_policy flow-21 flow-21-introspection
K -n agentgateway-system rollout status deploy/ext-auth-service-enterprise-agentgateway --timeout=180s

step "3. No token, and a token Keycloak never issued"
expect_code "no token is refused" '401|403' "$GW_URL/flow-21/data"
expect_code "unknown token is refused" '401|403' -H "Authorization: Bearer not-a-real-token" "$GW_URL/flow-21/data"

step "4. A live token"
T="$(kc_token alice)" || die "no token for alice"
expect_eq "Keycloak says the token is active" true "$(curl -s -u agw-introspector:agw-introspector-secret \
  "$KC_LOCAL/realms/agw/protocol/openid-connect/token/introspect" --data-urlencode "token=$T" | jq -r .active)"
expect_code "live token is accepted (200)" 200 -H "Authorization: Bearer $T" "$GW_URL/flow-21/data"

step "5. Revoke the token; its signature and expiry are still valid"
curl -s -o /dev/null -u agw-client:agw-client-secret "$KC_LOCAL/realms/agw/protocol/openid-connect/revoke" \
  --data-urlencode "token=$T" -d token_type_hint=access_token
expect_eq "Keycloak now says the token is inactive" false "$(curl -s -u agw-introspector:agw-introspector-secret \
  "$KC_LOCAL/realms/agw/protocol/openid-connect/token/introspect" --data-urlencode "token=$T" | jq -r .active)"
expect_code "revoked token is refused at once" '401|403' -H "Authorization: Bearer $T" "$GW_URL/flow-21/data"
NOW=$(date +%s); EXP="$(claims "$T" | jq -r .exp)"
[ "$EXP" -gt "$NOW" ] && pass "the revoked token had not expired" "exp in $((EXP-NOW)) s" || fail "the revoked token had not expired"

finish
