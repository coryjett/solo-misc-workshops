#!/usr/bin/env bash
# Flow 07 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo backend, route, JWT policy with claim mapping"
apply_echo flow-07
K apply -f "$HERE/flow.yaml"
wait_route flow-07 flow-07
wait_policy flow-07 flow-07-jwt-and-mapping

step "3. No token"
expect_code "no token is refused (401)" 401 "$GW_URL/flow-07/data"

step "4. Alice (team-engineering) and Bob (team-sales)"
A="$(kc_token alice)" || die "no token for alice"
B="$(kc_token bob)" || die "no token for bob"
expect_code "alice is accepted (200)" 200 -H "Authorization: Bearer $A" "$GW_URL/flow-07/data"
RA="$(curl -s -H "Authorization: Bearer $A" -H "x-user-id: spoofed" "$GW_URL/flow-07/data")"
RB="$(curl -s -H "Authorization: Bearer $B" "$GW_URL/flow-07/data")"
expect_eq "alice's request carries the engineering key" "Bearer demo-engineering-key" "$(printf '%s' "$RA" | jq -r '.headers.authorization')"
expect_eq "bob's request carries the sales key" "Bearer demo-sales-key" "$(printf '%s' "$RB" | jq -r '.headers.authorization')"
expect_eq "x-user-id comes from the token, not the client" alice "$(printf '%s' "$RA" | jq -r '.headers["x-user-id"]')"
expect_eq "x-team for bob" sales "$(printf '%s' "$RB" | jq -r '.headers["x-team"]')"

finish
