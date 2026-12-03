#!/usr/bin/env bash
# Flow 04b example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# setup.sh plays the MCP client (as MCP Inspector would): discovery, registration, authorization with
# PKCE, token. common/browser.py plays the user's browser: realm agw sign-in, consent page, realm saas sign-in.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

SAAS="http://keycloak.keycloak.svc.cluster.local:8080/realms/saas"
RES="$GW_URL/flow-04b/mcp"
REDIRECT="http://localhost:6274/oauth/callback"

kc_admin() { curl -s -m 20 "$KC_LOCAL/realms/master/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r '.access_token // empty'; }
kc_post() { curl -s -o /dev/null -w '%{http_code}' -X POST "$KC_LOCAL/admin/realms$1" -H "Authorization: Bearer $AT" \
  -H 'Content-Type: application/json' -d "$2"; }
browser() { python3 "$COMMON_DIR/browser.py" "$@" --cookies "$WORK/jar.txt"; }

step "1. Base: cluster, agentgateway with the STS, the OAuth issuer and its consent page, Keycloak"
"$COMMON_DIR/setup-base.sh" --sts --values "$HERE/issuer-values.yaml" || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Keycloak: the issuer's client in realm agw, and the upstream provider (realm saas)"
AT="$(kc_admin)"; [ -n "$AT" ] || die "no Keycloak admin token"
expect_match "client agw-issuer in realm agw" '^(201|409)$' "$(kc_post /agw/clients '{"clientId":"agw-issuer","secret":"agw-issuer-secret",
  "publicClient":false,"standardFlowEnabled":true,"directAccessGrantsEnabled":false,
  "redirectUris":["http://localhost:8888/oauth-issuer/callback/downstream"],
  "protocolMappers":[{"name":"aud-agw-issuer","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper",
    "config":{"included.client.audience":"agw-issuer","access.token.claim":"true","id.token.claim":"true"}}]}')"
expect_match "realm saas with client agw-upstream" '^(201|409)$' "$(kc_post '' '{"realm":"saas","enabled":true,"sslRequired":"none",
  "clients":[{"clientId":"agw-upstream","secret":"agw-upstream-secret","publicClient":false,"standardFlowEnabled":true,
    "directAccessGrantsEnabled":false,"redirectUris":["http://localhost:8888/oauth-issuer/callback/upstream"]}],
  "users":[
   {"username":"alice","enabled":true,"email":"alice@saas.example.com","emailVerified":true,"firstName":"Alice","lastName":"Saas",
    "credentials":[{"type":"password","value":"alice-saas","temporary":false}]},
   {"username":"bob","enabled":true,"email":"bob@saas.example.com","emailVerified":true,"firstName":"Bob","lastName":"Saas",
    "credentials":[{"type":"password","value":"bob-saas","temporary":false}]}]}')"

step "3. Echo MCP server, upstream client secret, backend, elicitation policy, routes"
apply_echo flow-04b
K -n flow-04b create secret generic saas-upstream-oauth --from-literal=client_secret=agw-upstream-secret \
  --dry-run=client -o yaml | K apply -f - >/dev/null
K apply -f "$HERE/flow.yaml"
wait_route flow-04b flow-04b
wait_route flow-04b oauth-issuer
wait_policy flow-04b flow-04b-elicit

step "4. Discovery: 401 without a token, then the metadata that points at the gateway's issuer"
expect_code "MCP without a token is refused (401)" 401 -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' "$RES"
WWW="$(curl -s -D - -o /dev/null -X POST -H 'Content-Type: application/json' -d '{}' "$RES" | grep -i '^www-authenticate:' | tr -d '\r')"
expect_match "401 names the protected resource metadata" "resource_metadata=\"[^\"]*/.well-known/oauth-protected-resource/flow-04b/mcp\"" "$WWW"
PRM="$(curl -s "$GW_URL/.well-known/oauth-protected-resource/flow-04b/mcp")"
expect_eq "resource metadata: authorization server is the resource URL" "$RES" "$(printf '%s' "$PRM" | jq -r '.authorization_servers[0] // "none"')"
ASM="$(curl -s "$GW_URL/.well-known/oauth-authorization-server/flow-04b/mcp")"
AUTHZ="$(printf '%s' "$ASM" | jq -r '.authorization_endpoint // empty')"
TOKEP="$(printf '%s' "$ASM" | jq -r '.token_endpoint // empty')"
REG="$(printf '%s' "$ASM" | jq -r '.registration_endpoint // empty')"
expect_eq "authorization server metadata: endpoints on the gateway's issuer" \
  "$GW_URL/oauth-issuer/authorize $GW_URL/oauth-issuer/token $GW_URL/oauth-issuer/register" "$AUTHZ $TOKEP $REG"

step "5. The MCP client registers (DCR) and starts authorization with PKCE"
CLIENT="$(curl -s -X POST "$REG" -H 'Content-Type: application/json' -d '{"client_name":"setup.sh","redirect_uris":["'"$REDIRECT"'"],
  "grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}' | jq -r '.client_id // empty')"
expect_eq "registration returns the issuer's client ID" agw-issuer "$CLIENT"
read -r VERIFIER CHALLENGE < <(python3 -c 'import base64,hashlib,secrets
v=secrets.token_urlsafe(48); c=base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode(); print(v,c)')
STATE="s$(date +%s)"
AURL="$AUTHZ?$(python3 -c 'import sys,urllib.parse as u
print(u.urlencode({"response_type":"code","client_id":sys.argv[1],"redirect_uri":sys.argv[2],"state":sys.argv[3],
 "code_challenge":sys.argv[4],"code_challenge_method":"S256","resource":sys.argv[5],"scope":"openid profile"}))' \
  "$CLIENT" "$REDIRECT" "$STATE" "$CHALLENGE" "$RES")"

step "6. The user's browser: realm agw sign-in, the gateway's consent page, realm saas sign-in"
rm -f "$WORK/jar.txt"
B="$(browser "$AURL" --user alice --password alice --stop-prefix "$GW_URL/oauth-issuer/consent")"
CONSENT="$(printf '%s' "$B" | jq -r .location)"
expect_match "after the realm agw sign-in, the issuer shows its consent page" "^$GW_URL/oauth-issuer/consent\?state=" "$CONSENT"
PAGE="$(curl -s "$CONSENT")"
expect_match "consent page shows this backend's platform name" 'Example AI Gateway \(SaaS stand-in\)' "$PAGE"
B="$(browser "$CONSENT" --accept-consent --stop-prefix "$SAAS/")"
UP="$(printf '%s' "$B" | jq -r .location)"
expect_match "Continue leads to the upstream provider's authorize endpoint" "^$SAAS/protocol/openid-connect/auth\?.*client_id=agw-upstream" "$UP"
B="$(browser "$UP" --user alice --password alice-saas --stop-prefix "$REDIRECT")"
CB="$(printf '%s' "$B" | jq -r .location)"
expect_match "after the realm saas sign-in, the issuer returns a code to the MCP client" "^$REDIRECT\?.*code=.*state=$STATE|^$REDIRECT\?.*state=$STATE.*code=" "$CB"
CODE="$(python3 -c 'import sys,urllib.parse as u; print(u.parse_qs(u.urlparse(sys.argv[1]).query).get("code",[""])[0])' "$CB")"

step "7. The MCP client exchanges the code for the user's realm agw token"
TOK="$(curl -s -X POST "$TOKEP" -d grant_type=authorization_code --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$REDIRECT" -d "client_id=$CLIENT" --data-urlencode "code_verifier=$VERIFIER")"
TA="$(printf '%s' "$TOK" | jq -r '.access_token // empty')"
[ -n "$TA" ] && pass "token endpoint returns an access token" || fail "token endpoint returns an access token" "$(printf '%s' "$TOK" | head -c 200)"
C="$(claims "$TA")"
echo "client got: $(printf '%s' "$C" | jq -c '{iss, azp, aud, preferred_username}')"
expect_eq "the client's token is the IdP's (realm agw), not an upstream token" "$KC_ISSUER alice" "$(printf '%s' "$C" | jq -r '"\(.iss) \(.preferred_username)"')"

step "8. First MCP call: no prompt, the MCP server gets alice's upstream token"
W=""
for i in $(seq 1 20); do
  W="$(mcp_whoami "$RES" -H "Authorization: Bearer $TA")"
  printf '%s' "$W" | jq -e '.authorization_claims.iss' >/dev/null 2>&1 && break
  sleep 3
done
echo "MCP server saw: $(printf '%s' "$W" | jq -c '.authorization_claims | {iss, azp, preferred_username}' 2>/dev/null || printf '%s' "$W" | head -c 300)"
expect_eq "MCP server got a token from the upstream provider" "$SAAS" "$(printf '%s' "$W" | jq -r '.authorization_claims.iss // "none"' 2>/dev/null)"
expect_eq "issued to the gateway's upstream client" agw-upstream "$(printf '%s' "$W" | jq -r '.authorization_claims.azp // "none"' 2>/dev/null)"
expect_eq "for alice's upstream account" alice "$(printf '%s' "$W" | jq -r '.authorization_claims.preferred_username // "none"' 2>/dev/null)"

step "9. Bob, with a valid realm agw token but no stored upstream credential"
TB="$(kc_token bob)" || die "no token for bob"
code="$(curl -s -o "$WORK/bb" -w '%{http_code}' -X POST "$RES" -H "Authorization: Bearer $TB" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}')"
echo "HTTP $code: $(head -c 200 "$WORK/bb")"
expect_eq "bob gets 400 with an authorization URL, not alice's credential" 400 "$code"

finish
