#!/usr/bin/env bash
# Flow 16 example (Okta preset), non-interactive: the same steps as README.md, then PASS/FAIL checks.
# Needs an Okta org with on-behalf-of token exchange. SKIPs (exit 78) unless these are set:
#   OKTA_DOMAIN OKTA_AUTH_SERVER_ID OKTA_CLIENT_ID OKTA_CLIENT_SECRET   (the gateway's API Services app)
#   OKTA_TEST_CLIENT_ID OKTA_USERNAME OKTA_PASSWORD                     (a test app and user for the user token)
# The Google preset in README.md is not run here.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
require_env OKTA_DOMAIN OKTA_AUTH_SERVER_ID OKTA_CLIENT_ID OKTA_CLIENT_SECRET OKTA_TEST_CLIENT_ID OKTA_USERNAME OKTA_PASSWORD
trap pf_stop_all EXIT
OKTA_SCOPE="${OKTA_SCOPE:-backend.read}"

step "1. The user's Okta access token (password grant, which stands in for the app's sign-in)"
UT="$(curl -s -m 30 "https://$OKTA_DOMAIN/oauth2/$OKTA_AUTH_SERVER_ID/v1/token" \
  -d grant_type=password -d "client_id=$OKTA_TEST_CLIENT_ID" \
  --data-urlencode "username=$OKTA_USERNAME" --data-urlencode "password=$OKTA_PASSWORD" \
  -d scope=openid | jq -r '.access_token // empty')"
[ -n "$UT" ] || die "no user token from Okta (check the test app, the access policy rule and the password-only sign-on policy)"
claims "$UT" | jq '{iss, aud, cid, scp}'
USER_SUB="$(claims "$UT" | jq -r .sub)"

step "2. Base: cluster and agentgateway (no Keycloak)"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "3. Echo backend and the gateway's Okta client secret"
apply_echo flow-16
K -n flow-16 create secret generic okta-client --from-literal=clientSecret="$OKTA_CLIENT_SECRET" \
  --dry-run=client -o yaml | K apply -f - >/dev/null && pass "secret flow-16/okta-client created" || fail "secret flow-16/okta-client created"

step "4. Okta backend, route, JWT policy and exchange"
"$HERE/render.sh" | K apply -f -
wait_route flow-16 flow-16
wait_policy flow-16 flow-16-jwt
wait_policy flow-16 flow-16-okta

step "5. No token"
expect_code "no token is refused (401)" 401 "$GW_URL/flow-16/headers"

step "6. The user calls; the backend receives the exchanged token"
expect_code "user token is accepted (200)" 200 -H "Authorization: Bearer $UT" "$GW_URL/flow-16/headers"
R="$(curl -s -m 30 -H "Authorization: Bearer $UT" "$GW_URL/flow-16/headers")"
echo "backend saw: $(printf '%s' "$R" | jq -c '.authorization_claims | {iss, aud, sub, cid, scp, act}')"
expect_eq "subject is still the user" "$USER_SUB" "$(printf '%s' "$R" | jq -r '.authorization_claims.sub // "none"')"
expect_match "exchanged token carries the backend scope" "\"$OKTA_SCOPE\"" "$(printf '%s' "$R" | jq -c '.authorization_claims.scp')"
if [ "$(printf '%s' "$R" | jq -r '.headers.authorization // ""')" != "Bearer $UT" ]; then
  pass "backend did not get the user's original token"
else
  fail "backend did not get the user's original token"
fi

finish
