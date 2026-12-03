#!/usr/bin/env bash
# Flow 20 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# common/browser.py stands in for the browser: it follows the redirects and fills in the Keycloak form.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway (with ext-auth and ext-cache), Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo app, AuthConfig, route and policy"
apply_echo flow-20
K apply -f "$HERE/flow.yaml"
wait_route flow-20 flow-20
wait_policy flow-20 flow-20-oidc
K -n agentgateway-system rollout status deploy/ext-auth-service-enterprise-agentgateway --timeout=180s

step "3. A browser without a session is sent to Keycloak"
expect_code "no session: redirect (302)" 302 "$GW_URL/flow-20/app"
LOC="$(curl -s -o /dev/null -w '%{redirect_url}' "$GW_URL/flow-20/app")"
expect_match "redirect goes to Keycloak's authorization endpoint" 'realms/agw/protocol/openid-connect/auth' "$LOC"
expect_match "with the gateway's callback" 'redirect_uri=http%3A%2F%2Flocalhost%3A8888%2Fflow-20%2Fcallback' "$LOC"

step "4. Sign in as alice in the (scripted) browser"
JAR="$WORK/flow-20.cookies"; rm -f "$JAR"
OUT="$(python3 "$COMMON_DIR/browser.py" "$GW_URL/flow-20/app" --user alice --password alice --cookies "$JAR")"
echo "browser ended at: $(printf '%s' "$OUT" | jq -r '"\(.status) \(.url)"')"; printf '%s' "$OUT" | jq -r '.hops[]?' 
expect_eq "after sign-in the app answers (200)" 200 "$(printf '%s' "$OUT" | jq -r .status)"
IDT="$(printf '%s' "$OUT" | jq -r '.body | fromjson? | .headers["x-id-token"] // empty')"
expect_eq "app receives alice's ID token in x-id-token" alice "$(claims "$IDT" | jq -r '.preferred_username // "none"')"

step "5. The session cookie keeps alice signed in"
OUT2="$(python3 "$COMMON_DIR/browser.py" "$GW_URL/flow-20/app/again" --cookies "$JAR")"
expect_eq "second request with the cookie: 200, no sign-in" 200 "$(printf '%s' "$OUT2" | jq -r .status)"

finish
