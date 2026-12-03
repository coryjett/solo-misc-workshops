#!/usr/bin/env bash
# Flow 10 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "2. Echo backend, OPA, route and ext_authz policy"
apply_echo flow-10
K apply -f "$HERE/flow.yaml"
K -n flow-10 rollout status deploy/opa --timeout=180s
wait_route flow-10 flow-10
wait_policy flow-10 flow-10-ext-authz

step "3. Public path: OPA allows"
expect_code "public path is allowed (200)" 200 "$GW_URL/flow-10/public"
R="$(curl -s "$GW_URL/flow-10/public")"
expect_eq "OPA's header reached the backend" opa "$(printf '%s' "$R" | jq -r '.headers["x-authz-by"] // "none"')"

step "4. Admin path: OPA denies without the role, allows with it"
expect_code "admin path without role is denied (403)" 403 "$GW_URL/flow-10/admin"
expect_code "admin path with x-role: admin is allowed (200)" 200 -H "x-role: admin" "$GW_URL/flow-10/admin"

step "5. Fail closed: no OPA, no access"
K -n flow-10 scale deploy/opa --replicas=0
K -n flow-10 wait --for=delete pod -l app=opa --timeout=120s >/dev/null 2>&1
expect_code "with OPA down, even the public path is refused" '403|5[0-9][0-9]' "$GW_URL/flow-10/public"
K -n flow-10 scale deploy/opa --replicas=1

finish
