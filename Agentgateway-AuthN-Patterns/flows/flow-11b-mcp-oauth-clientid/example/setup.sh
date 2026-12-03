#!/usr/bin/env bash
# Flow 11b example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# The script plays the MCP client: it follows the 401 to the discovery documents, "registers" (the gateway
# answers with the pre-registered client ID, Keycloak is not called), signs alice in with authorization
# code + PKCE (common/browser.py fills in the Keycloak form), then calls the MCP server with the token.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

RESOURCE="http://localhost:8888/flow-11b/mcp"
CLIENT="flow-11b-mcp"
CALLBACK="http://localhost:33418/callback"      # the MCP client's redirect URI; nothing listens there
KC_ADMIN="$KC_LOCAL/admin/realms/agw"
KC_CONNECT=(--connect-to keycloak.keycloak.svc.cluster.local:8080:127.0.0.1:8080)

kc_admin_token() {
  curl -s -m 20 "$KC_LOCAL/realms/master/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r '.access_token // empty'
}
kc_client_count() { curl -s -H "Authorization: Bearer $(kc_admin_token)" "$KC_ADMIN/clients?max=1000" | jq 'length'; }

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Keycloak: the pre-registered public MCP client $CLIENT"
AT="$(kc_admin_token)"; [ -n "$AT" ] || die "no Keycloak admin token"
if ! curl -s -H "Authorization: Bearer $AT" "$KC_ADMIN/clients?clientId=$CLIENT" | jq -e '.[0]' >/dev/null; then
  curl -s -o /dev/null -w 'create client: %{http_code}\n' -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' \
    "$KC_ADMIN/clients" -d "$(jq -n --arg id "$CLIENT" --arg aud "$RESOURCE" '{clientId:$id,name:"Pre-registered MCP client (flow 11b)",
      enabled:true,publicClient:true,standardFlowEnabled:true,directAccessGrantsEnabled:false,consentRequired:false,
      redirectUris:["http://localhost:33418/*","http://localhost:6274/*","http://127.0.0.1:6274/*"],webOrigins:["*"],
      attributes:{"pkce.code.challenge.method":"S256"},
      protocolMappers:[{name:"aud-flow-11b-mcp",protocol:"openid-connect",protocolMapper:"oidc-audience-mapper",
        config:{"included.custom.audience":$aud,"access.token.claim":"true","id.token.claim":"false"}}]}')"
fi
expect_eq "Keycloak client $CLIENT is public" true \
  "$(curl -s -H "Authorization: Bearer $AT" "$KC_ADMIN/clients?clientId=$CLIENT" | jq -r '.[0].publicClient // "none"')"

step "3. Echo MCP server, MCP backend, route and MCP auth policy with clientId"
apply_echo flow-11b
K apply -f "$HERE/flow.yaml"
wait_route flow-11b flow-11b
wait_policy flow-11b flow-11b-mcp-auth

step "4. The MCP client connects without a token"
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
expect_code "MCP without a token is refused (401)" 401 -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d "$INIT" "$RESOURCE"
WWW="$(curl -s -o /dev/null -D - -X POST -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d "$INIT" "$RESOURCE" | grep -i '^www-authenticate:' | tr -d '\r')"
echo "$WWW"
expect_match "401 points at the protected resource metadata" \
  'resource_metadata="http://localhost:8888/\.well-known/oauth-protected-resource/flow-11b/mcp"' "$WWW"
PRM_URL="$(printf '%s' "$WWW" | sed -n 's/.*resource_metadata="\([^"]*\)".*/\1/p')"
[ -n "$PRM_URL" ] || PRM_URL="http://localhost:8888/.well-known/oauth-protected-resource/flow-11b/mcp"

step "5. Discovery: protected resource metadata, then authorization server metadata"
PRM="$(curl -s "$PRM_URL")"; printf '%s' "$PRM" | jq . 2>/dev/null || echo "$PRM"
expect_eq "resource metadata names the MCP resource" "$RESOURCE" "$(printf '%s' "$PRM" | jq -r '.resource // "none"' 2>/dev/null)"
AS="$(printf '%s' "$PRM" | jq -r '.authorization_servers[0] // empty' 2>/dev/null)"
expect_eq "authorization server is the gateway" "$RESOURCE" "$AS"
ASM_URL="http://localhost:8888/.well-known/oauth-authorization-server${AS#http://localhost:8888}"
ASM="$(curl -s "$ASM_URL")"
printf '%s' "$ASM" | jq '{issuer, authorization_endpoint, token_endpoint, registration_endpoint}' 2>/dev/null || echo "$ASM" | head -c 400
REG="$(printf '%s' "$ASM" | jq -r '.registration_endpoint // empty' 2>/dev/null)"
AUTHZ="$(printf '%s' "$ASM" | jq -r '.authorization_endpoint // empty' 2>/dev/null)"
TOKEN_EP="$(printf '%s' "$ASM" | jq -r '.token_endpoint // empty' 2>/dev/null)"
expect_eq "registration goes to the gateway" "$ASM_URL/client-registration" "$REG"

step "6. Registration: the gateway answers with the pre-registered client ID"
BEFORE="$(kc_client_count)"
REGBODY="$(jq -n --arg cb "$CALLBACK" '{client_name:"flow-11b example MCP client",redirect_uris:[$cb],
  grant_types:["authorization_code"],response_types:["code"],token_endpoint_auth_method:"none"}')"
RR="$(curl -s -w '\n%{http_code}' -H 'Content-Type: application/json' -d "$REGBODY" "${REG:-$ASM_URL/client-registration}")"
RCODE="$(printf '%s' "$RR" | tail -1)"; RJSON="$(printf '%s' "$RR" | sed '$d')"
printf '%s' "$RJSON" | jq . 2>/dev/null || echo "$RJSON"
expect_eq "registration answered (201)" 201 "$RCODE"
expect_eq "registration returns the configured client ID" "$CLIENT" "$(printf '%s' "$RJSON" | jq -r '.client_id // "none"' 2>/dev/null)"
expect_eq "no new client was created in Keycloak" "$BEFORE" "$(kc_client_count)"

step "7. Alice signs in: authorization code with PKCE, client $CLIENT"
read -r VERIFIER CHALLENGE < <(python3 -c 'import base64,hashlib,secrets
v=secrets.token_urlsafe(48); c=base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode(); print(v,c)')
Q="$(python3 -c 'import sys,urllib.parse as u; print(u.urlencode({"response_type":"code","client_id":sys.argv[1],"redirect_uri":sys.argv[2],
  "scope":"openid email","state":"flow11b","code_challenge":sys.argv[3],"code_challenge_method":"S256","resource":sys.argv[4]}))' \
  "$CLIENT" "$CALLBACK" "$CHALLENGE" "$RESOURCE")"
B="$(python3 "$COMMON_DIR/browser.py" "${AUTHZ:-$KC_ISSUER/protocol/openid-connect/auth}?$Q" --user alice --password alice \
  --accept-consent --stop-prefix "$CALLBACK")"
LOC="$(printf '%s' "$B" | jq -r .location)"
CODE="$(python3 -c 'import sys,urllib.parse as u; print(u.parse_qs(u.urlparse(sys.argv[1]).query).get("code",[""])[0])' "$LOC")"
[ -n "$CODE" ] && pass "Keycloak returned an authorization code" || fail "Keycloak returned an authorization code" "$(printf '%s' "$B" | jq -c '{status,url}')"
TR="$(curl -s "${KC_CONNECT[@]}" "${TOKEN_EP:-$KC_ISSUER/protocol/openid-connect/token}" -d grant_type=authorization_code \
  -d "client_id=$CLIENT" -d "code=$CODE" -d "redirect_uri=$CALLBACK" -d "code_verifier=$VERIFIER")"
TOKEN="$(printf '%s' "$TR" | jq -r '.access_token // empty')"
[ -n "$TOKEN" ] && pass "token from the code and the PKCE verifier" || fail "token from the code and the PKCE verifier" "$(printf '%s' "$TR" | jq -c '{error,error_description}' 2>/dev/null)"
claims "$TOKEN" | jq '{iss, aud, azp, preferred_username}'
expect_eq "token was issued to the pre-registered client" "$CLIENT" "$(claims "$TOKEN" | jq -r '.azp // "none"')"
expect_match "token audience includes the MCP resource" "\"$RESOURCE\"" "$(claims "$TOKEN" | jq -c '[.aud] | flatten')"

step "8. The MCP client calls the whoami tool with the token"
W=""
for i in $(seq 1 20); do
  W="$(mcp_whoami "$RESOURCE" -H "Authorization: Bearer $TOKEN")"
  printf '%s' "$W" | jq -e 'has("authorization_present")' >/dev/null 2>&1 && break
  sleep 3
done
echo "MCP server answered: $(printf '%s' "$W" | head -c 400)"
expect_eq "MCP tool call succeeds with the pre-registered client's token" true \
  "$(printf '%s' "$W" | jq -r 'has("authorization_present")' 2>/dev/null || echo false)"

step "9. A Keycloak token for another audience"
OTHER="$(kc_token alice)" || die "no token from Keycloak"
expect_code "token without the MCP resource audience is refused (401)" 401 -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -H "Authorization: Bearer $OTHER" -d "$INIT" "$RESOURCE"

finish
