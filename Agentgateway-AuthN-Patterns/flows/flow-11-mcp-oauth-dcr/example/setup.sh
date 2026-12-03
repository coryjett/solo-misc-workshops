#!/usr/bin/env bash
# Flow 11 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# The script plays the MCP client: it follows the 401 to the discovery documents, registers a client
# through the gateway, signs alice in with authorization code + PKCE (common/browser.py fills in the
# Keycloak form and the consent page), then calls the MCP server with the token.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

RESOURCE="http://localhost:8888/flow-11/mcp"
CALLBACK="http://localhost:33418/callback"      # the MCP client's redirect URI; nothing listens there
KC_ADMIN="$KC_LOCAL/admin/realms/agw"
# Keycloak's advertised endpoints use its in-cluster name; reach them through the port-forward.
KC_CONNECT=(--connect-to keycloak.keycloak.svc.cluster.local:8080:127.0.0.1:8080)

kc_admin_token() {
  curl -s -m 20 "$KC_LOCAL/realms/master/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r '.access_token // empty'
}

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Keycloak: audience scope for the MCP resource, anonymous DCR allowed (local test only)"
AT="$(kc_admin_token)"; [ -n "$AT" ] || die "no Keycloak admin token"
A=(-H "Authorization: Bearer $AT")
# A client scope that puts the MCP resource URL in aud, added to every new client, including DCR clients.
if ! curl -s "${A[@]}" "$KC_ADMIN/client-scopes" | jq -e '.[] | select(.name=="flow-11-mcp")' >/dev/null; then
  curl -s -o /dev/null -w 'create scope: %{http_code}\n' "${A[@]}" -H 'Content-Type: application/json' "$KC_ADMIN/client-scopes" \
    -d "$(jq -n --arg aud "$RESOURCE" '{name:"flow-11-mcp",protocol:"openid-connect",
      attributes:{"include.in.token.scope":"false"},
      protocolMappers:[{name:"aud-flow-11-mcp",protocol:"openid-connect",protocolMapper:"oidc-audience-mapper",
        config:{"included.custom.audience":$aud,"access.token.claim":"true","id.token.claim":"false"}}]}')"
fi
SCOPE_ID="$(curl -s "${A[@]}" "$KC_ADMIN/client-scopes" | jq -r '.[] | select(.name=="flow-11-mcp") | .id')"
curl -s -o /dev/null -w 'default scope: %{http_code}\n' -X PUT "${A[@]}" "$KC_ADMIN/default-default-client-scopes/$SCOPE_ID"
# Anonymous DCR is limited by "Trusted Hosts" and "Allowed Client Templates" policies; remove both here.
for id in $(curl -s "${A[@]}" "$KC_ADMIN/components?type=org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy" |
            jq -r '.[] | select(.providerId=="trusted-hosts" or (.providerId=="allowed-client-templates" and .subType=="anonymous")) | .id'); do
  curl -s -o /dev/null -w 'remove DCR policy: %{http_code}\n' -X DELETE "${A[@]}" "$KC_ADMIN/components/$id"
done
[ -n "$SCOPE_ID" ] && pass "Keycloak scope flow-11-mcp in place" || fail "Keycloak scope flow-11-mcp in place"

step "3. Echo MCP server, MCP backend, route and MCP auth policy"
apply_echo flow-11
K apply -f "$HERE/flow.yaml"
wait_route flow-11 flow-11
wait_policy flow-11 flow-11-mcp-auth

step "4. The MCP client connects without a token"
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
expect_code "MCP without a token is refused (401)" 401 -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d "$INIT" "$RESOURCE"
WWW="$(curl -s -o /dev/null -D - -X POST -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d "$INIT" "$RESOURCE" | grep -i '^www-authenticate:' | tr -d '\r')"
echo "$WWW"
expect_match "401 points at the protected resource metadata" \
  'resource_metadata="http://localhost:8888/\.well-known/oauth-protected-resource/flow-11/mcp"' "$WWW"
PRM_URL="$(printf '%s' "$WWW" | sed -n 's/.*resource_metadata="\([^"]*\)".*/\1/p')"
[ -n "$PRM_URL" ] || PRM_URL="http://localhost:8888/.well-known/oauth-protected-resource/flow-11/mcp"

step "5. Discovery: protected resource metadata, then authorization server metadata"
PRM="$(curl -s "$PRM_URL")"; printf '%s' "$PRM" | jq . 2>/dev/null || echo "$PRM"
expect_eq "resource metadata names the MCP resource" "$RESOURCE" "$(printf '%s' "$PRM" | jq -r '.resource // "none"' 2>/dev/null)"
AS="$(printf '%s' "$PRM" | jq -r '.authorization_servers[0] // empty' 2>/dev/null)"
expect_eq "authorization server is the gateway" "$RESOURCE" "$AS"
# RFC 8414: insert the well-known segment between the host and the issuer path.
ASM_URL="http://localhost:8888/.well-known/oauth-authorization-server${AS#http://localhost:8888}"
ASM="$(curl -s "$ASM_URL")"
printf '%s' "$ASM" | jq '{issuer, authorization_endpoint, token_endpoint, registration_endpoint}' 2>/dev/null || echo "$ASM" | head -c 400
REG="$(printf '%s' "$ASM" | jq -r '.registration_endpoint // empty' 2>/dev/null)"
AUTHZ="$(printf '%s' "$ASM" | jq -r '.authorization_endpoint // empty' 2>/dev/null)"
TOKEN_EP="$(printf '%s' "$ASM" | jq -r '.token_endpoint // empty' 2>/dev/null)"
expect_eq "registration goes through the gateway" "$ASM_URL/client-registration" "$REG"
expect_match "sign-in happens at Keycloak" '^http://keycloak\.keycloak\.svc\.cluster\.local:8080/realms/agw/protocol/openid-connect/auth$' "$AUTHZ"

step "6. Dynamic client registration through the gateway"
REGBODY="$(jq -n --arg cb "$CALLBACK" '{client_name:"flow-11 example MCP client",redirect_uris:[$cb],
  grant_types:["authorization_code"],response_types:["code"],token_endpoint_auth_method:"none"}')"
RR="$(curl -s -w '\n%{http_code}' -H 'Content-Type: application/json' -d "$REGBODY" "${REG:-$ASM_URL/client-registration}")"
RCODE="$(printf '%s' "$RR" | tail -1)"; RJSON="$(printf '%s' "$RR" | sed '$d')"
CLIENT_ID="$(printf '%s' "$RJSON" | jq -r '.client_id // empty' 2>/dev/null)"
echo "registration: HTTP $RCODE, client_id $CLIENT_ID"
expect_eq "Keycloak registered a new client (201)" 201 "$RCODE"
AT="$(kc_admin_token)"
FOUND="$(curl -s -H "Authorization: Bearer $AT" "$KC_ADMIN/clients?clientId=$CLIENT_ID" | jq -r '.[0].publicClient // "none"' 2>/dev/null)"
expect_eq "the new client exists in Keycloak as a public client" true "$FOUND"

step "7. Alice signs in: authorization code with PKCE"
read -r VERIFIER CHALLENGE < <(python3 -c 'import base64,hashlib,secrets
v=secrets.token_urlsafe(48); c=base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode(); print(v,c)')
Q="$(python3 -c 'import sys,urllib.parse as u; print(u.urlencode({"response_type":"code","client_id":sys.argv[1],"redirect_uri":sys.argv[2],
  "scope":"openid email","state":"flow11","code_challenge":sys.argv[3],"code_challenge_method":"S256","resource":sys.argv[4]}))' \
  "$CLIENT_ID" "$CALLBACK" "$CHALLENGE" "$RESOURCE")"
B="$(python3 "$COMMON_DIR/browser.py" "${AUTHZ:-$KC_ISSUER/protocol/openid-connect/auth}?$Q" --user alice --password alice \
  --accept-consent --stop-prefix "$CALLBACK")"
LOC="$(printf '%s' "$B" | jq -r .location)"
CODE="$(python3 -c 'import sys,urllib.parse as u; print(u.parse_qs(u.urlparse(sys.argv[1]).query).get("code",[""])[0])' "$LOC")"
[ -n "$CODE" ] && pass "Keycloak returned an authorization code" || fail "Keycloak returned an authorization code" "$(printf '%s' "$B" | jq -c '{status,url}')"
TR="$(curl -s "${KC_CONNECT[@]}" "${TOKEN_EP:-$KC_ISSUER/protocol/openid-connect/token}" -d grant_type=authorization_code \
  -d "client_id=$CLIENT_ID" -d "code=$CODE" -d "redirect_uri=$CALLBACK" -d "code_verifier=$VERIFIER")"
TOKEN="$(printf '%s' "$TR" | jq -r '.access_token // empty')"
[ -n "$TOKEN" ] && pass "token from the code and the PKCE verifier" || fail "token from the code and the PKCE verifier" "$(printf '%s' "$TR" | jq -c '{error,error_description}' 2>/dev/null)"
claims "$TOKEN" | jq '{iss, aud, azp, preferred_username}'
expect_match "token audience includes the MCP resource" "\"$RESOURCE\"" "$(claims "$TOKEN" | jq -c '[.aud] | flatten')"

step "8. The MCP client calls the whoami tool with the token"
W=""
for i in $(seq 1 20); do
  W="$(mcp_whoami "$RESOURCE" -H "Authorization: Bearer $TOKEN")"
  printf '%s' "$W" | jq -e 'has("authorization_present")' >/dev/null 2>&1 && break
  sleep 3
done
echo "MCP server answered: $(printf '%s' "$W" | head -c 400)"
expect_eq "MCP tool call succeeds with the DCR client's token" true \
  "$(printf '%s' "$W" | jq -r 'has("authorization_present")' 2>/dev/null || echo false)"

step "9. A Keycloak token for another audience"
OTHER="$(kc_token alice)" || die "no token from Keycloak"
expect_code "token without the MCP resource audience is refused (401)" 401 -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -H "Authorization: Bearer $OTHER" -d "$INIT" "$RESOURCE"

finish
