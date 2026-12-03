#!/usr/bin/env bash
# Flow 04 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# The user's browser sign-in at the upstream provider is done by common/browser.py.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

SAAS="http://keycloak.keycloak.svc.cluster.local:8080/realms/saas"
MCP="$GW_URL/flow-04/mcp"
INIT_BODY='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"local-agent","version":"1"}}}'

kc_admin() { curl -s -m 20 "$KC_LOCAL/realms/master/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r '.access_token // empty'; }
# kc_post <path> <json>: POST to the Keycloak admin API; prints the HTTP status.
kc_post() { curl -s -o /dev/null -w '%{http_code}' -X POST "$KC_LOCAL/admin/realms$1" -H "Authorization: Bearer $AT" \
  -H 'Content-Type: application/json' -d "$2"; }
# agent_init <token>: the agent's initialize; prints "<status> <body>".
agent_init() { curl -s -m 30 -o "$WORK/b" -w '%{http_code}' -X POST "$MCP" -H "Authorization: Bearer $1" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -D "$WORK/h" -d "$INIT_BODY" || true; }

step "1. Base: cluster, agentgateway with the STS and the OAuth issuer, Keycloak"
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
apply_echo flow-04
K -n flow-04 create secret generic saas-upstream-oauth --from-literal=client_secret=agw-upstream-secret \
  --dry-run=client -o yaml | K apply -f - >/dev/null
K apply -f "$HERE/flow.yaml"
wait_route flow-04 flow-04
wait_route flow-04 oauth-issuer
wait_policy flow-04 flow-04-elicit

step "4. Without a token"
expect_code "MCP without a token is refused (401)" 401 -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -d "$INIT_BODY" "$MCP"

step "5. Alice's agent calls with her own token; no upstream credential yet"
TA="$(kc_token alice)" || die "no token for alice"
code=""; for i in $(seq 1 30); do code="$(agent_init "$TA")"; [ "$code" = 400 ] && break; sleep 3; done
URL="$(jq -r '.url // empty' "$WORK/b" 2>/dev/null)"
echo "HTTP $code: $(head -c 300 "$WORK/b")"
expect_eq "initialize answers 400 with a URL" 400 "$code"
expect_match "the URL is the upstream provider's authorize endpoint (realm saas)" "^$SAAS/protocol/openid-connect/auth\?.*client_id=agw-upstream" "$URL"
expect_match "with the gateway's upstream callback" 'redirect_uri=http%3A%2F%2Flocalhost%3A8888%2Foauth-issuer%2Fcallback%2Fupstream' "$URL"

step "6. Alice opens the URL and signs in at the upstream provider"
B="$(python3 "$COMMON_DIR/browser.py" "$URL" --user alice --password alice-saas)"
echo "browser ended at: $(printf '%s' "$B" | jq -r .url) (HTTP $(printf '%s' "$B" | jq -r .status))"
expect_match "the gateway shows Authorization complete" '[Aa]uthorization complete' "$(printf '%s' "$B" | jq -r .body)"

step "7. The agent retries: the MCP server gets alice's upstream token"
W=""
for i in $(seq 1 20); do
  W="$(mcp_whoami "$MCP" -H "Authorization: Bearer $TA")"
  printf '%s' "$W" | jq -e '.authorization_claims.iss' >/dev/null 2>&1 && break
  sleep 3
done
echo "MCP server saw: $(printf '%s' "$W" | jq -c '.authorization_claims | {iss, azp, preferred_username}' 2>/dev/null || printf '%s' "$W" | head -c 300)"
expect_eq "MCP server got a token from the upstream provider" "$SAAS" "$(printf '%s' "$W" | jq -r '.authorization_claims.iss // "none"' 2>/dev/null)"
expect_eq "issued to the gateway's upstream client" agw-upstream "$(printf '%s' "$W" | jq -r '.authorization_claims.azp // "none"' 2>/dev/null)"
expect_eq "for alice's upstream account" alice "$(printf '%s' "$W" | jq -r '.authorization_claims.preferred_username // "none"' 2>/dev/null)"

step "8. Bob's agent: no stored credential for bob"
TB="$(kc_token bob)" || die "no token for bob"
expect_eq "bob gets 400 with his own authorize URL" 400 "$(agent_init "$TB")"

finish
