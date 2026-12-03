#!/usr/bin/env bash
# Flow 12 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo backend, app key, route and policy"
apply_echo flow-12
K apply -f "$HERE/flow.yaml"
wait_route flow-12 flow-12
wait_policy flow-12 flow-12-two-credentials

T="$(kc_token alice)" || die "no token for alice"
KEY=demo-app-key-portal-0001

step "3. Each credential alone is not enough"
expect_code "neither credential (401)" 401 "$GW_URL/flow-12/data"
expect_code "user JWT only (401)" 401 -H "Authorization: Bearer $T" "$GW_URL/flow-12/data"
expect_code "app key only (401)" 401 -H "x-api-key: $KEY" "$GW_URL/flow-12/data"
expect_code "swapped headers (401)" 401 -H "Authorization: Bearer $KEY" -H "x-api-key: $T" "$GW_URL/flow-12/data"

step "4. Both credentials"
expect_code "user JWT and app key (200)" 200 -H "Authorization: Bearer $T" -H "x-api-key: $KEY" "$GW_URL/flow-12/data"
R="$(curl -s -H "Authorization: Bearer $T" -H "x-api-key: $KEY" "$GW_URL/flow-12/data")"
expect_eq "backend learns the user" alice "$(printf '%s' "$R" | jq -r '.headers["x-user-id"]')"
expect_eq "backend learns the app" portal-app "$(printf '%s' "$R" | jq -r '.headers["x-app"]')"
expect_eq "neither credential reaches the backend" "none none" \
  "$(printf '%s' "$R" | jq -r '"\(.headers.authorization // "none") \(.headers["x-api-key"] // "none")"')"

finish
