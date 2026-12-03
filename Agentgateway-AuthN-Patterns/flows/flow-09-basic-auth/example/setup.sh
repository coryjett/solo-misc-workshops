#!/usr/bin/env bash
# Flow 09 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "2. Echo backend, route and basic auth policy"
apply_echo flow-09
K apply -f "$HERE/flow.yaml"
wait_route flow-09 flow-09
wait_policy flow-09 flow-09-basic

step "3. No credentials: 401 with a Basic challenge"
expect_code "no credentials are refused (401)" 401 "$GW_URL/flow-09/status"
CH="$(curl -s -D - -o /dev/null "$GW_URL/flow-09/status" | grep -i '^www-authenticate' | tr -d '\r')"
expect_match "challenge names the realm" 'Basic realm="flow-09"' "$CH"

step "4. Wrong password, then the right one"
expect_code "wrong password is refused (401)" 401 -u ops:wrong "$GW_URL/flow-09/status"
expect_code "ops with its password is accepted (200)" 200 -u ops:ops-demo-pass "$GW_URL/flow-09/status"
expect_code "audit with its password is accepted (200)" 200 -u audit:audit-demo-pass "$GW_URL/flow-09/status"
R="$(curl -s -u ops:ops-demo-pass "$GW_URL/flow-09/status")"
expect_eq "the password does not reach the backend" none "$(printf '%s' "$R" | jq -r '.headers.authorization // "none"')"

finish
