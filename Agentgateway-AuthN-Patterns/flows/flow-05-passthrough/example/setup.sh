#!/usr/bin/env bash
# Flow 05 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo backend, two routes, JWT policy and passthrough"
apply_echo flow-05
K apply -f "$HERE/flow.yaml"
wait_route flow-05 flow-05-strip
wait_route flow-05 flow-05-pass
wait_policy flow-05 flow-05-jwt
wait_policy flow-05 flow-05-passthrough

TOKEN="$(kc_token alice)" || die "no token from Keycloak"

step "3. No token on either route"
expect_code "no token on /pass is refused (401)" 401 "$GW_URL/flow-05/pass"

step "4. JWT policy only: the backend gets no token"
expect_code "alice on /strip (200)" 200 -H "Authorization: Bearer $TOKEN" "$GW_URL/flow-05/strip"
R="$(curl -s -H "Authorization: Bearer $TOKEN" "$GW_URL/flow-05/strip")"
expect_eq "backend on /strip got no Authorization header" none "$(printf '%s' "$R" | jq -r '.headers.authorization // "none"')"

step "5. Passthrough: the backend gets the client's own token"
expect_code "alice on /pass (200)" 200 -H "Authorization: Bearer $TOKEN" "$GW_URL/flow-05/pass"
R="$(curl -s -H "Authorization: Bearer $TOKEN" "$GW_URL/flow-05/pass")"
GOT="$(printf '%s' "$R" | jq -r '.headers.authorization // "none"')"
if [ "$GOT" = "Bearer $TOKEN" ]; then pass "backend on /pass got the identical token"; else fail "backend on /pass got the identical token" "got: $(printf '%s' "$GOT" | cut -c1-40)"; fi

finish
