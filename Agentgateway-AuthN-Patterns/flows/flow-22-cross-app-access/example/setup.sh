#!/usr/bin/env bash
# Flow 22 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# Needs an IdP and a resource authorization server that support Cross App Access (ID-JAG). SKIPs (exit 78)
# unless these are set:
#   XAA_ISSUER XAA_JWKS_URL XAA_CLIENT_ID XAA_CLIENT_SECRET XAA_IDP_TOKEN_URL   (the IdP and the gateway's client there)
#   XAA_RAS_TOKEN_URL XAA_RAS_CLIENT_ID XAA_RAS_CLIENT_SECRET XAA_AUDIENCE      (the RAS and the gateway's client there)
# plus a user ID token: XAA_ID_TOKEN, or XAA_USERNAME and XAA_PASSWORD for the password grant at the IdP.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
require_env XAA_ISSUER XAA_JWKS_URL XAA_CLIENT_ID XAA_CLIENT_SECRET XAA_IDP_TOKEN_URL \
  XAA_RAS_TOKEN_URL XAA_RAS_CLIENT_ID XAA_RAS_CLIENT_SECRET XAA_AUDIENCE
if [ -z "${XAA_ID_TOKEN:-}" ] && { [ -z "${XAA_USERNAME:-}" ] || [ -z "${XAA_PASSWORD:-}" ]; }; then
  echo "SKIP: this flow needs an external account. Set XAA_ID_TOKEN, or XAA_USERNAME and XAA_PASSWORD, and run again."
  exit 78
fi
trap pf_stop_all EXIT

step "1. The user's OIDC ID token from the IdP"
if [ -n "${XAA_ID_TOKEN:-}" ]; then
  IDT="$XAA_ID_TOKEN"
else
  # Password grant, test setups only. It stands in for the app's sign-in.
  IDT="$(curl -s -m 30 -u "$XAA_CLIENT_ID:$XAA_CLIENT_SECRET" "$XAA_IDP_TOKEN_URL" \
    -d grant_type=password --data-urlencode "username=$XAA_USERNAME" --data-urlencode "password=$XAA_PASSWORD" \
    -d scope=openid | jq -r '.id_token // empty')"
fi
[ -n "$IDT" ] || die "no ID token from the IdP"
claims "$IDT" | jq '{iss, aud, sub}'

step "2. Base: cluster and agentgateway (no Keycloak)"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "3. Echo backend and the gateway's two client secrets"
apply_echo flow-22
K -n flow-22 create secret generic xaa-idp-client --from-literal=clientSecret="$XAA_CLIENT_SECRET" \
  --dry-run=client -o yaml | K apply -f - >/dev/null && pass "secret flow-22/xaa-idp-client created" || fail "secret flow-22/xaa-idp-client created"
K -n flow-22 create secret generic xaa-ras-client --from-literal=clientSecret="$XAA_RAS_CLIENT_SECRET" \
  --dry-run=client -o yaml | K apply -f - >/dev/null && pass "secret flow-22/xaa-ras-client created" || fail "secret flow-22/xaa-ras-client created"

step "4. Route, JWT policy and Cross App Access"
"$HERE/render.sh" | K apply -f -
wait_route flow-22 flow-22
wait_policy flow-22 flow-22-jwt
wait_policy flow-22 flow-22-xaa

step "5. No token, and a token that is not a JWT"
expect_code "no token is refused (401)" 401 "$GW_URL/flow-22/todos"
expect_code "invalid token is refused (401)" 401 -H "Authorization: Bearer not.a.jwt" "$GW_URL/flow-22/todos"

step "6. The user calls with the ID token; the backend receives the RAS access token"
expect_code "ID token is accepted (200)" 200 -H "Authorization: Bearer $IDT" "$GW_URL/flow-22/todos"
R="$(curl -s -m 30 -H "Authorization: Bearer $IDT" "$GW_URL/flow-22/todos")"
echo "backend saw: $(printf '%s' "$R" | jq -c '(.authorization_claims // {}) | {iss, aud, sub, azp, scope}')"
BA="$(printf '%s' "$R" | jq -r '.headers.authorization // ""')"
case "$BA" in "Bearer "?*) pass "backend got a bearer token" ;; *) fail "backend got a bearer token" "no Authorization header" ;; esac
if [ -n "$BA" ] && [ "$BA" != "Bearer $IDT" ]; then pass "backend did not get the user's ID token"; else fail "backend did not get the user's ID token"; fi

finish
