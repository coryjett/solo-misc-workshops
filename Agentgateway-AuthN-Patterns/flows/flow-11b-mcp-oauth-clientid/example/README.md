# Flow 11b example: MCP OAuth sign-in with a pre-registered client ID

**Shows:** the same MCP OAuth discovery as Flow 11, but no client registers at the IdP. The gateway answers registration with one pre-registered public client ID, and every MCP client signs in with it (PKCE).

- MCP URL: `http://localhost:8888/flow-11b/mcp` (echo MCP server, tool `whoami`)
- IdP: Keycloak realm `agw`, public client `flow-11b-mcp` with PKCE (S256)
- `mcp.clientId: flow-11b-mcp`: registration returns this ID; Keycloak is not called
- For IdPs without dynamic registration (Entra ID, authentik) or where it is turned off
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

3. Register the MCP client in Keycloak once, as an admin would: public, PKCE, the MCP clients' redirect URIs, and an audience mapper for the MCP URL (Keycloak ignores the RFC 8707 `resource` parameter).

   ```sh
   KC=http://localhost:8080/admin/realms/agw
   AT=$(curl -s http://localhost:8080/realms/master/protocol/openid-connect/token \
     -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r .access_token)
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' $KC/clients -d '{
     "clientId":"flow-11b-mcp","publicClient":true,"standardFlowEnabled":true,"directAccessGrantsEnabled":false,
     "redirectUris":["http://localhost:33418/*","http://localhost:6274/*","http://127.0.0.1:6274/*"],"webOrigins":["*"],
     "attributes":{"pkce.code.challenge.method":"S256"},
     "protocolMappers":[{"name":"aud-flow-11b-mcp","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper",
       "config":{"included.custom.audience":"http://localhost:8888/flow-11b/mcp","access.token.claim":"true"}}]}'
   ```

   Expected: `201`.

4. Deploy the echo MCP server, the MCP backend, the route and the policy.

   ```sh
   kubectl create namespace flow-11b
   kubectl -n flow-11b apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-11b get enterpriseagentgatewaypolicy flow-11b-mcp-auth
   ```

   Expected: `ACCEPTED True`. The policy, in short:

   ```yaml
   traffic:
     jwtAuthentication:
       mode: Strict
       providers:
         - issuer: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw
           audiences: [ "http://localhost:8888/flow-11b/mcp" ]
           jwks: { remote: { url: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/protocol/openid-connect/certs } }
       mcp:
         provider: Keycloak
         clientId: flow-11b-mcp
         resourceMetadata:
           resource: http://localhost:8888/flow-11b/mcp
   ```

5. Connect without a token.

   ```sh
   curl -s -o /dev/null -D - http://localhost:8888/flow-11b/mcp -H 'Content-Type: application/json' \
     -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}' \
     | grep -iE '^HTTP|^www-authenticate'
   ```

   Expected: `401` and `www-authenticate: Bearer resource_metadata="http://localhost:8888/.well-known/oauth-protected-resource/flow-11b/mcp"`.

6. Read the discovery documents.

   ```sh
   curl -s http://localhost:8888/.well-known/oauth-protected-resource/flow-11b/mcp | jq '{resource, authorization_servers}'
   curl -s http://localhost:8888/.well-known/oauth-authorization-server/flow-11b/mcp \
     | jq '{issuer, authorization_endpoint, registration_endpoint}'
   ```

   Expected: `resource` and `authorization_servers[0]` are `http://localhost:8888/flow-11b/mcp`; `authorization_endpoint` is Keycloak's; `registration_endpoint` is the gateway's `.../flow-11b/mcp/client-registration`.

7. Register, as an MCP client does on first connect.

   ```sh
   curl -s -w '\nHTTP %{http_code}\n' http://localhost:8888/.well-known/oauth-authorization-server/flow-11b/mcp/client-registration \
     -H 'Content-Type: application/json' \
     -d '{"client_name":"my MCP client","redirect_uris":["http://localhost:33418/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}'
   ```

   Expected: `HTTP 201` with `"client_id":"flow-11b-mcp"` and `"token_endpoint_auth_method":"none"`. Run it twice: the ID is always the same, and Keycloak's client list does not grow.

8. Sign in with a real MCP client (optional, interactive).

   ```sh
   npx @modelcontextprotocol/inspector@0.22.0
   ```

   - Transport: Streamable HTTP, URL `http://localhost:8888/flow-11b/mcp`, then Open Auth Settings and run the OAuth flow
   - Sign in as `alice` / `alice`
   - Expected: the token has `azp: flow-11b-mcp` and `aud` with `http://localhost:8888/flow-11b/mcp`; `whoami` runs

   Inspector's callback (port 6274) is already in the client's redirect URIs. Add your own MCP client's redirect URIs to `flow-11b-mcp` before you use it. `setup.sh` signs in with curl instead: authorization code with PKCE, then `tools/call whoami`.

9. A Keycloak token for a different audience is refused.

   ```sh
   TOKEN=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice -d scope=openid | jq -r .access_token)
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-11b/mcp -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
   ```

   Expected: `401`.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-11b
../../common/cleanup.sh   # deletes the whole kind cluster, the Keycloak client included
```

## Notes

- The client must be public (PKCE): the registration answer says `token_endpoint_auth_method: none`, so MCP clients send no secret.
- The same `clientId` short-circuit works with any provider; with `provider: Entra` it is required, because Entra ID has no dynamic registration.

## Docs

- [About MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/about/)
- [Set up MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/setup/)
