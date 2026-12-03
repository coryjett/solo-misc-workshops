# Flow 11 example: MCP OAuth sign-in with dynamic client registration

**Shows:** an MCP client that knows only the MCP URL finds the IdP through the gateway, registers itself, signs the user in and calls the MCP server with the token.

- MCP URL: `http://localhost:8888/flow-11/mcp` (echo MCP server, tool `whoami`)
- IdP: Keycloak realm `agw`, adapted by the gateway (`mcp.provider: Keycloak`)
- The gateway serves the discovery documents and proxies client registration to Keycloak
- The token must carry the MCP URL as its audience
- Tested in CI: yes. `setup.sh` plays the MCP client with curl and `common/browser.py`

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3
- `export AGENTGATEWAY_LICENSE_KEY=<key>`
- This line in `/etc/hosts`, so your browser reaches Keycloak by the issuer's name:

  ```
  127.0.0.1 keycloak.keycloak.svc.cluster.local
  ```

- Optional, to try a real MCP client: Node.js for MCP Inspector
- Run the commands from this folder

## Steps

1. Create the base (cluster, agentgateway, Keycloak).

   ```sh
   ../../common/setup-base.sh --keycloak
   ```

   Expected: `BASE-READY`.

2. In a second terminal, open the port-forwards (Gateway `localhost:8888`, Keycloak `localhost:8080`).

   ```sh
   ../../common/port-forward.sh
   ```

3. Prepare Keycloak for MCP clients. Keycloak ignores the RFC 8707 `resource` parameter, so a default client scope puts the MCP URL in `aud` for every new client. Anonymous registration is limited by two policies; this local test removes them.

   ```sh
   KC=http://localhost:8080/admin/realms/agw
   AT=$(curl -s http://localhost:8080/realms/master/protocol/openid-connect/token \
     -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r .access_token)
   curl -s -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' $KC/client-scopes -d '{
     "name":"flow-11-mcp","protocol":"openid-connect","attributes":{"include.in.token.scope":"false"},
     "protocolMappers":[{"name":"aud-flow-11-mcp","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper",
       "config":{"included.custom.audience":"http://localhost:8888/flow-11/mcp","access.token.claim":"true"}}]}'
   SCOPE_ID=$(curl -s -H "Authorization: Bearer $AT" $KC/client-scopes | jq -r '.[] | select(.name=="flow-11-mcp") | .id')
   curl -s -X PUT -H "Authorization: Bearer $AT" $KC/default-default-client-scopes/$SCOPE_ID
   for id in $(curl -s -H "Authorization: Bearer $AT" "$KC/components?type=org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy" \
     | jq -r '.[] | select(.providerId=="trusted-hosts" or (.providerId=="allowed-client-templates" and .subType=="anonymous")) | .id'); do
     curl -s -X DELETE -H "Authorization: Bearer $AT" $KC/components/$id
   done
   ```

   Expected: no output. Local test only: in production keep the registration policies and restrict redirect hosts, scopes and mappers.

4. Deploy the echo MCP server, the MCP backend, the route and the policy.

   ```sh
   kubectl create namespace flow-11
   kubectl -n flow-11 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-11 get enterpriseagentgatewaypolicy flow-11-mcp-auth
   ```

   Expected: `ACCEPTED True`. The route also matches the two discovery paths. The policy, in short:

   ```yaml
   traffic:
     jwtAuthentication:
       mode: Strict
       providers:
         - issuer: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw
           audiences: [ "http://localhost:8888/flow-11/mcp" ]
           jwks: { remote: { url: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/protocol/openid-connect/certs } }
       mcp:
         provider: Keycloak
         resourceMetadata:
           resource: http://localhost:8888/flow-11/mcp
           scopesSupported: [ openid, email ]
           bearerMethodsSupported: [ header ]
   ```

5. Connect without a token.

   ```sh
   curl -s -o /dev/null -D - http://localhost:8888/flow-11/mcp -H 'Content-Type: application/json' \
     -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}' \
     | grep -iE '^HTTP|^www-authenticate'
   ```

   Expected: `401` and `www-authenticate: Bearer resource_metadata="http://localhost:8888/.well-known/oauth-protected-resource/flow-11/mcp"`.

6. Read the discovery documents.

   ```sh
   curl -s http://localhost:8888/.well-known/oauth-protected-resource/flow-11/mcp | jq '{resource, authorization_servers}'
   curl -s http://localhost:8888/.well-known/oauth-authorization-server/flow-11/mcp \
     | jq '{issuer, authorization_endpoint, token_endpoint, registration_endpoint}'
   ```

   Expected:
   - `resource` and `authorization_servers[0]`: `http://localhost:8888/flow-11/mcp` (the gateway stands in as the authorization server)
   - `authorization_endpoint` and `token_endpoint`: Keycloak's, under `http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/`
   - `registration_endpoint`: `http://localhost:8888/.well-known/oauth-authorization-server/flow-11/mcp/client-registration` (proxied, because Keycloak sends no CORS headers for it)

7. Register a client, as an MCP client does on first connect.

   ```sh
   curl -s http://localhost:8888/.well-known/oauth-authorization-server/flow-11/mcp/client-registration \
     -H 'Content-Type: application/json' \
     -d '{"client_name":"my MCP client","redirect_uris":["http://localhost:33418/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}' \
     | jq '{client_id, token_endpoint_auth_method}'
   ```

   Expected: a new `client_id` (a UUID) and `"none"`: Keycloak created a public client.

8. Sign in with a real MCP client (optional, interactive).

   ```sh
   npx @modelcontextprotocol/inspector@0.22.0
   ```

   - Transport: Streamable HTTP, URL `http://localhost:8888/flow-11/mcp`, then Open Auth Settings and run the OAuth flow
   - Sign in as `alice` / `alice` and accept the consent page
   - Expected: the token has `aud` with `http://localhost:8888/flow-11/mcp`, and `whoami` runs without another sign-in

   `setup.sh` does the same with curl: authorization code with PKCE, then `initialize` and `tools/call whoami` with the token.

9. A Keycloak token for a different audience is refused.

   ```sh
   TOKEN=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice -d scope=openid | jq -r .access_token)
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-11/mcp -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
   ```

   Expected: `401`. That token was issued to another client, so it lacks the MCP URL in `aud`.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-11
../../common/cleanup.sh   # deletes the whole kind cluster, Keycloak changes included
```

## Notes

- `mcp` needs `mode: Strict` and exactly one provider.
- Browser-based MCP clients also need CORS on the route (an HTTPRoute `CORS` filter); the discovery and registration answers already carry CORS headers.
- MCP Inspector 2.x rejects the callback with an issuer mismatch; the docs use 0.22.0.

## Docs

- [Set up MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/setup/)
- [Keycloak for MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/keycloak/)
