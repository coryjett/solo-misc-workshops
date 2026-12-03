#!/usr/bin/env bash
# Flow 17 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# Needs a Microsoft Entra ID tenant. SKIPs (exit 78) unless ENTRA_TENANT_ID, ENTRA_CLIENT_ID and
# ENTRA_CLIENT_SECRET are set, plus a user token: ENTRA_USER_TOKEN, or ENTRA_USERNAME and ENTRA_PASSWORD
# for the password grant (a test user without MFA).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
require_env ENTRA_TENANT_ID ENTRA_CLIENT_ID ENTRA_CLIENT_SECRET
if [ -z "${ENTRA_USER_TOKEN:-}" ] && { [ -z "${ENTRA_USERNAME:-}" ] || [ -z "${ENTRA_PASSWORD:-}" ]; }; then
  echo "SKIP: this flow needs an external account. Set ENTRA_USER_TOKEN, or ENTRA_USERNAME and ENTRA_PASSWORD, and run again."
  exit 78
fi
trap pf_stop_all EXIT

step "1. The user's Entra token for the middle-tier app"
if [ -n "${ENTRA_USER_TOKEN:-}" ]; then
  UT="$ENTRA_USER_TOKEN"
else
  # Password grant (ROPC), test tenants only. It stands in for the app's interactive sign-in.
  UT="$(curl -s -m 30 "https://login.microsoftonline.com/$ENTRA_TENANT_ID/oauth2/v2.0/token" \
    -d grant_type=password -d "client_id=$ENTRA_CLIENT_ID" --data-urlencode "client_secret=$ENTRA_CLIENT_SECRET" \
    --data-urlencode "username=$ENTRA_USERNAME" --data-urlencode "password=$ENTRA_PASSWORD" \
    --data-urlencode "scope=${ENTRA_USER_SCOPE:-api://$ENTRA_CLIENT_ID/access_as_user}" | jq -r '.access_token // empty')"
fi
[ -n "$UT" ] || die "no user token from Entra (check the exposed API scope, consent and that the user has no MFA)"
claims "$UT" | jq '{iss, aud, ver, scp}'
USER_OID="$(claims "$UT" | jq -r '.oid // empty')"

step "2. Base: cluster and agentgateway (no Keycloak)"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "3. Echo backend and the middle-tier app's client secret"
apply_echo flow-17
K -n flow-17 create secret generic entra-obo-client-secret --from-literal=client_secret="$ENTRA_CLIENT_SECRET" \
  --dry-run=client -o yaml | K apply -f - >/dev/null \
  && pass "secret flow-17/entra-obo-client-secret created" || fail "secret flow-17/entra-obo-client-secret created"

step "4. Entra backend, route, JWT policy and OBO exchange"
"$HERE/render.sh" | K apply -f -
wait_route flow-17 flow-17
wait_policy flow-17 flow-17-jwt
wait_policy flow-17 flow-17-obo

step "5. No token"
expect_code "no token is refused (401)" 401 "$GW_URL/flow-17/me"

step "6. The user calls; the backend receives the OBO token"
expect_code "user token is accepted (200)" 200 -H "Authorization: Bearer $UT" "$GW_URL/flow-17/me"
R="$(curl -s -m 30 -H "Authorization: Bearer $UT" "$GW_URL/flow-17/me")"
echo "backend saw: $(printf '%s' "$R" | jq -c '.authorization_claims | {aud, scp, appid, azp}')"
if [ -z "${ENTRA_OBO_SCOPE:-}" ]; then
  expect_match "OBO token is for Microsoft Graph" '"(https://graph\.microsoft\.com|00000003-0000-0000-c000-000000000000)"' \
    "$(printf '%s' "$R" | jq -c '.authorization_claims.aud')"
fi
expect_eq "OBO token is for the same user (oid)" "$USER_OID" "$(printf '%s' "$R" | jq -r '.authorization_claims.oid // "none"')"
if [ "$(printf '%s' "$R" | jq -r '.headers.authorization // ""')" != "Bearer $UT" ]; then
  pass "backend did not get the user's original token"
else
  fail "backend did not get the user's original token"
fi

finish
