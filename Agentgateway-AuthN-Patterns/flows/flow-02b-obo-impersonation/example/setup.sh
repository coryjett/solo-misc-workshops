#!/usr/bin/env bash
# Flow 02b example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway with the STS, Keycloak"
"$COMMON_DIR/setup-base.sh" --sts || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo MCP server, MCP backend, route, JWT policy and impersonation"
apply_echo flow-02b
K apply -f "$HERE/flow.yaml"
wait_route flow-02b flow-02b
wait_policy flow-02b flow-02b-jwt
wait_policy flow-02b flow-02b-impersonation

U="$GW_URL/flow-02b/mcp"
step "3. No token"
expect_code "MCP without a token is refused (401)" 401 -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' "$U"

step "4. Alice calls the whoami tool"
UT="$(kc_token alice)" || die "no token for alice"
W=""
for i in $(seq 1 20); do
  W="$(mcp_whoami "$U" -H "Authorization: Bearer $UT")"
  printf '%s' "$W" | jq -e '.authorization_claims.iss' >/dev/null 2>&1 && break
  sleep 3
done
echo "MCP server saw: $(printf '%s' "$W" | jq -c '.authorization_claims | {iss, sub, act}' 2>/dev/null || printf '%s' "$W" | head -c 300)"
expect_eq "MCP server got a token from the STS" "$STS_ISSUER" "$(printf '%s' "$W" | jq -r '.authorization_claims.iss // "none"' 2>/dev/null)"
expect_eq "for the same user" "$(claims "$UT" | jq -r .sub)" "$(printf '%s' "$W" | jq -r '.authorization_claims.sub // "none"' 2>/dev/null)"
expect_eq "with no act claim (impersonation)" none "$(printf '%s' "$W" | jq -r '.authorization_claims.act // "none"' 2>/dev/null)"

finish
