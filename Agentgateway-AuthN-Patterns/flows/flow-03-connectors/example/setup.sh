#!/usr/bin/env bash
# Flow 03 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# The "Connect" click on the Connectors page is replaced by the same three API calls the page makes,
# and the provider sign-in by common/browser.py.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

UI_URL="http://localhost:8090"
SAAS="http://keycloak.keycloak.svc.cluster.local:8080/realms/saas"
MCP="$GW_URL/flow-03/mcp"
AUD="solo-connector://enterpriseagentgateway.solo.io/EnterpriseAgentgatewayBackend/flow-03/flow-03-tools/saas"
PV="2025-11-25"

kc_admin() { curl -s -m 20 "$KC_LOCAL/realms/master/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r '.access_token // empty'; }

# MCP helpers with the protocol version that has URL-mode elicitation.
# init <token>: sets CODE (HTTP status), SID and INIT (the initialize result JSON).
# Call it directly, not in $(...): a subshell would lose SID.
init() {
  local code
  code="$(curl -s -m 30 -D "$WORK/h" -o "$WORK/b" -w '%{http_code}' "$MCP" -H "Authorization: Bearer $1" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"'"$PV"'","capabilities":{"elicitation":{"url":{}}},"clientInfo":{"name":"curl","version":"1"}}}' || true)"
  SID="$(grep -i '^mcp-session-id:' "$WORK/h" | awk '{print $2}' | tr -d '\r')"
  INIT="$(sed -n 's/^data: //p' "$WORK/b")"; [ -n "$INIT" ] || INIT="$(cat "$WORK/b")"
  rpc "$1" '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null
  CODE="$code"
}
# rpc <token> <json>: one request in the current session; prints the JSON-RPC response.
rpc() {
  local out
  out="$(curl -s -m 30 "$MCP" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' -H "mcp-session-id: $SID" -H "mcp-protocol-version: $PV" -d "$2" || true)"
  printf '%s' "$out" | grep -q '^data: ' && out="$(printf '%s' "$out" | sed -n 's/^data: //p' | tail -1)"
  printf '%s' "$out"
}
call() { rpc "$1" '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"'"$2"'","arguments":{}}}'; }
tools() { rpc "$1" '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | jq -c '[.result.tools[]?.name] | sort' 2>/dev/null; }

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_keycloak

step "2. Database and UI client secret, then the identity service and the Connectors page"
K apply -f "$HERE/identity.yaml" >/dev/null || die "identity.yaml failed"
K -n identity-db rollout status deploy/postgres --timeout=180s || die "PostgreSQL not ready"
"$COMMON_DIR/setup-base.sh" --identity || die "identity setup failed"
K -n agentgateway-system rollout status deploy/enterprise-agentgateway-identity --timeout=300s || die "identity service not ready"
K apply -f "$HERE/identity-config.yaml" >/dev/null || die "EnterpriseIdentityConfig failed"
ready() { printf '%s' "$C" | grep -q 'Accepted=True' && printf '%s' "$C" | grep -q 'StoreReady=True' && printf '%s' "$C" | grep -q 'CryptoReady=True'; }
for i in $(seq 1 60); do
  C="$(K -n agentgateway-system get enterpriseidentityconfig default -o jsonpath='{range .status.conditions[*]}{.type}={.status} {end}' 2>/dev/null)"
  ready && break; sleep 3
done
if ready; then pass "identity service ready (Accepted, StoreReady, CryptoReady)" "$C"; else fail "identity service ready (Accepted, StoreReady, CryptoReady)" "$C"; fi
pf_gateway; pf ui agentgateway-system svc/enterprise-agentgateway-ui 8090:80

step "3. The SaaS stand-in: Keycloak realm saas with client agw-connector"
AT="$(kc_admin)"; [ -n "$AT" ] || die "no Keycloak admin token"
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$KC_LOCAL/admin/realms" -H "Authorization: Bearer $AT" \
  -H 'Content-Type: application/json' -d @- <<EOF
{"realm":"saas","enabled":true,"sslRequired":"none",
 "clients":[{"clientId":"agw-connector","secret":"agw-connector-secret","publicClient":false,
   "standardFlowEnabled":true,"directAccessGrantsEnabled":false,
   "redirectUris":["$UI_URL/api/connectors/v1/callback"]}],
 "users":[
  {"username":"alice","enabled":true,"email":"alice@saas.example.com","emailVerified":true,"firstName":"Alice","lastName":"Saas",
   "credentials":[{"type":"password","value":"alice-saas","temporary":false}]},
  {"username":"bob","enabled":true,"email":"bob@saas.example.com","emailVerified":true,"firstName":"Bob","lastName":"Saas",
   "credentials":[{"type":"password","value":"bob-saas","temporary":false}]}]}
EOF
)"
expect_match "realm saas created" '^(201|409)$' "$code"

step "4. Connector client secret, echo MCP server, backend, route and JWT policy"
apply_echo flow-03
K -n flow-03 create secret generic saas-oauth-client --from-literal=client_secret=agw-connector-secret \
  --dry-run=client -o yaml | K apply -f - >/dev/null
K apply -f "$HERE/flow.yaml"
wait_route flow-03 flow-03
wait_policy flow-03 flow-03-jwt
for i in $(seq 1 40); do
  C="$(K -n agentgateway-system get enterpriseidentityconfig default -o jsonpath='{.status.conditions[?(@.type=="ConnectorsReady")].status}' 2>/dev/null)"
  [ "$C" = True ] && break; sleep 3
done
expect_eq "identity service indexed the connector (ConnectorsReady)" True "$C"

step "5. Alice's agent opens an MCP session before she connected"
TA="$(kc_token alice)" || die "no token for alice"
expect_code "MCP without a token is refused (401)" 401 -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' "$MCP"
for i in $(seq 1 30); do init "$TA"; code="$CODE"; [ "$code" = 200 ] && break; sleep 3; done
expect_eq "initialize succeeds (200)" 200 "$code"
INSTR="$(printf '%s' "$INIT" | jq -r '.result.instructions // ""' 2>/dev/null)"
echo "instructions: $INSTR"
expect_match "initialize lists the unconnected target with its grant link" 'SaaS stand-in requires authorization: http://localhost:8090/connectors\?audience=' "$INSTR"
expect_eq "tools/list shows only the open target" '["open_whoami"]' "$(tools "$TA")"
R="$(call "$TA" saas_whoami)"
echo "tools/call saas_whoami: $(printf '%s' "$R" | head -c 600)"
expect_eq "tools/call on the saas target returns URL elicitation (-32042)" "-32042" "$(printf '%s' "$R" | jq -r '.error.code // "none"' 2>/dev/null)"
expect_match "with the grant link" '^http://localhost:8090/connectors\?audience=' "$(printf '%s' "$R" | jq -r '.error.data.elicitations[0].url // ""' 2>/dev/null)"
W="$(call "$TA" open_whoami | jq -r '.result.content[0].text // "{}"' 2>/dev/null)"
expect_eq "the open target works in the same session" true "$(printf '%s' "$W" | jq -r 'has("authorization_present")' 2>/dev/null)"

step "6. Alice connects the target (the Connectors page's Connect button, as API calls)"
expect_eq "connectors API: target unauthorized" unauthorized "$(curl -s -G -H "Authorization: Bearer $TA" \
  "$UI_URL/api/connectors/v1/status" --data-urlencode "audience=$AUD" | jq -r '.status // "none"')"
S="$(curl -s -X POST -H "Authorization: Bearer $TA" -H 'Content-Type: application/json' "$UI_URL/api/connectors/v1/grants" \
  -d '{"audience":"'"$AUD"'","completion":{"type":"redirect","return_to":"'"$UI_URL/connectors"'"}}' | jq -r '.state // empty')"
[ -n "$S" ] && pass "authorization started (state issued)" || fail "authorization started (state issued)"
PROVIDER="$(curl -s -D "$WORK/ho" -G -H "Authorization: Bearer $TA" -H 'Accept: application/json' \
  "$UI_URL/api/connectors/v1/authorize" --data-urlencode "state=$S" | jq -r '.provider_url // empty')"
COOKIE="$(grep -i '^set-cookie: agw_connector_flow' "$WORK/ho" | head -1 | sed 's/^[Ss]et-[Cc]ookie: //; s/;.*//' | tr -d '\r')"
expect_match "hand-off returns the provider's authorize URL" "^$SAAS/protocol/openid-connect/auth" "$PROVIDER"
[ -n "$COOKIE" ] && pass "hand-off sets the browser binding cookie" || fail "hand-off sets the browser binding cookie"
B="$(python3 "$COMMON_DIR/browser.py" "$PROVIDER" --user alice --password alice-saas --stop-prefix "$UI_URL/api/connectors/v1/callback")"
CB="$(printf '%s' "$B" | jq -r .location)"
expect_match "alice signs in at the provider; it redirects to the callback with a code" 'callback\?.*code=' "$CB"
LOC="$(curl -s -o /dev/null -D - -H "Cookie: $COOKIE" "$CB" | grep -i '^location:' | tr -d '\r')"
expect_match "callback stores the grant (status=authorized)" 'status=authorized' "$LOC"
G="$(curl -s -H "Authorization: Bearer $TA" "$UI_URL/api/connectors/v1/grants" | jq -r '.[] | select(.target.section=="saas") | .status' 2>/dev/null | head -1)"
expect_eq "connectors API: alice's grant is authorized" authorized "$G"

step "7. A new session: the gateway sends alice's SaaS token to the MCP server"
init "$TA"; code="$CODE"
expect_eq "new session (200)" 200 "$code"
expect_eq "tools/list now includes the saas target" '["open_whoami","saas_whoami"]' "$(tools "$TA")"
W="$(call "$TA" saas_whoami | jq -r '.result.content[0].text // "{}"' 2>/dev/null)"
echo "MCP server saw: $(printf '%s' "$W" | jq -c '.authorization_claims | {iss, azp, preferred_username}' 2>/dev/null)"
expect_eq "MCP server got a token from the SaaS provider" "$SAAS" "$(printf '%s' "$W" | jq -r '.authorization_claims.iss // "none"' 2>/dev/null)"
expect_eq "issued to the connector client" agw-connector "$(printf '%s' "$W" | jq -r '.authorization_claims.azp // "none"' 2>/dev/null)"
expect_eq "for alice's SaaS account" alice "$(printf '%s' "$W" | jq -r '.authorization_claims.preferred_username // "none"' 2>/dev/null)"

step "8. Bob has not connected: same backend, no SaaS token for him"
TB="$(kc_token bob)" || die "no token for bob"
init "$TB"
R="$(call "$TB" saas_whoami)"
expect_eq "bob gets URL elicitation (-32042)" "-32042" "$(printf '%s' "$R" | jq -r '.error.code // "none"' 2>/dev/null)"
expect_eq "connectors API: bob's target unauthorized" unauthorized "$(curl -s -G -H "Authorization: Bearer $TB" \
  "$UI_URL/api/connectors/v1/status" --data-urlencode "audience=$AUD" | jq -r '.status // "none"')"

finish
