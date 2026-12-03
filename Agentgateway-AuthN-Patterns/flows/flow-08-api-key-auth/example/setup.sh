#!/usr/bin/env bash
# Flow 08 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "2. Echo backend, two API keys, route and policy"
apply_echo flow-08
K apply -f "$HERE/flow.yaml"
wait_route flow-08 flow-08
wait_policy flow-08 flow-08-api-keys

step "3. No key and a wrong key"
expect_code "no key is refused (401)" 401 "$GW_URL/flow-08/report"
expect_code "unknown key is refused (401)" 401 -H "Authorization: Bearer demo-key-unknown-9999" "$GW_URL/flow-08/report"

step "4. A valid key"
expect_code "reporting-app key is accepted (200)" 200 -H "Authorization: Bearer demo-key-reporting-0001" "$GW_URL/flow-08/report"
R="$(curl -s -H "Authorization: Bearer demo-key-reporting-0001" -H "x-app: spoofed" "$GW_URL/flow-08/report")"
expect_eq "backend learns the app from the key's metadata" reporting-app "$(printf '%s' "$R" | jq -r '.headers["x-app"]')"
expect_eq "backend learns the group" analytics "$(printf '%s' "$R" | jq -r '.headers["x-group"]')"
expect_eq "the key itself does not reach the backend" none "$(printf '%s' "$R" | jq -r '.headers.authorization // "none"')"

step "5. Revoke a key by deleting its Secret"
K -n flow-08 delete secret key-support-bot
expect_code "revoked key is refused (401)" 401 -H "Authorization: Bearer demo-key-support-0002" "$GW_URL/flow-08/report"

finish
