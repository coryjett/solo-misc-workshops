#!/usr/bin/env bash
# Flow 06 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo backend, Secret, route, JWT policy and static key"
apply_echo flow-06
K apply -f "$HERE/flow.yaml"
wait_route flow-06 flow-06
wait_policy flow-06 flow-06-jwt
wait_policy flow-06 flow-06-static-key

step "3. No token"
expect_code "no token is refused (401)" 401 "$GW_URL/flow-06/data"

step "4. Alice and Bob: the backend gets the shared key, never the user's JWT"
for u in alice bob; do
  T="$(kc_token "$u")" || die "no token for $u"
  expect_code "$u is accepted (200)" 200 -H "Authorization: Bearer $T" "$GW_URL/flow-06/data"
  R="$(curl -s -H "Authorization: Bearer $T" "$GW_URL/flow-06/data")"
  expect_eq "backend got the shared key for $u" "Bearer demo-shared-upstream-key" "$(printf '%s' "$R" | jq -r '.headers.authorization // "none"')"
done

finish
