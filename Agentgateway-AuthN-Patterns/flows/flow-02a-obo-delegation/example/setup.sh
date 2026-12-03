#!/usr/bin/env bash
# Flow 02a example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway with the STS, Keycloak"
"$COMMON_DIR/setup-base.sh" --sts || die "base setup failed"
pf_gateway; pf_keycloak
pf sts agentgateway-system svc/enterprise-agentgateway 7777:7777

step "2. Echo backend, agent ServiceAccounts, route and policy"
apply_echo flow-02a
K apply -f "$HERE/flow.yaml"
wait_route flow-02a flow-02a
wait_policy flow-02a flow-02a-delegated-only

# exchange <user token> <actor token>: the agent's call to the STS; prints the STS answer (JSON).
exchange() {
  local r i
  for i in 1 2 3 4 5 6; do
    r="$(curl -s -m 20 http://localhost:7777/oauth2/token \
      -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
      --data-urlencode "subject_token=$1" -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
      --data-urlencode "actor_token=$2" -d actor_token_type=urn:ietf:params:oauth:token-type:jwt \
      -d audience=agentgateway)"
    # The STS can answer empty, or without the IdP's keys, for a few seconds after it starts.
    [ -n "$r" ] && ! printf '%s' "$r" | grep -qE 'JWKS not available|no key found' && break
    sleep 3
  done
  printf '%s' "$r"
}

step "3. Alice signs in; her token names research-agent in may_act"
UT="$(kc_token alice)" || die "no token for alice"
expect_match "alice's token carries may_act" 'research-agent' "$(claims "$UT" | jq -c '.may_act')"

step "4. The agent exchanges alice's token and its own for a delegated token"
AT="$(K -n flow-02a create token research-agent --duration=10m)"
RESP="$(exchange "$UT" "$AT")"
DT="$(printf '%s' "$RESP" | jq -r '.access_token // empty')"
[ -n "$DT" ] || fail "STS issued a delegated token" "$(printf '%s' "$RESP" | head -c 300)"
DC="$(claims "$DT")"; echo "delegated token: $(printf '%s' "$DC" | jq -c '{iss, sub, act, aud}')"
expect_eq "delegated token is issued by the STS" "$STS_ISSUER" "$(printf '%s' "$DC" | jq -r .iss)"
expect_eq "sub is still alice" "$(claims "$UT" | jq -r .sub)" "$(printf '%s' "$DC" | jq -r .sub)"
expect_eq "act names the agent" "system:serviceaccount:flow-02a:research-agent" "$(printf '%s' "$DC" | jq -r .act.sub)"

step "5. Call the gateway"
expect_code "delegated token is admitted (200)" 200 -H "Authorization: Bearer $DT" "$GW_URL/flow-02a/data"
R="$(curl -s -H "Authorization: Bearer $DT" "$GW_URL/flow-02a/data")"
expect_eq "backend sees the agent acting for alice" "system:serviceaccount:flow-02a:research-agent" "$(printf '%s' "$R" | jq -r '.authorization_claims.act.sub // "none"')"
expect_code "alice's own token, no agent: refused (403)" 403 -H "Authorization: Bearer $UT" "$GW_URL/flow-02a/data"

step "6. The STS refuses what the user did not allow"
OT="$(K -n flow-02a create token ops-agent --duration=10m)"
expect_match "an agent not in may_act is refused by the STS" 'error' "$(exchange "$UT" "$OT")"
BT="$(kc_token bob)" || die "no token for bob"
expect_match "a user without may_act cannot delegate" 'error' "$(exchange "$BT" "$AT")"

finish
