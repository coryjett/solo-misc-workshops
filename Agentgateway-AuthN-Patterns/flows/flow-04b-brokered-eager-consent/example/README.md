# Flow 04b example: brokered elicitation with consent up front

**Shows:** an MCP client signs in through the gateway's OAuth issuer. In one browser trip the user signs in to the IdP, accepts the gateway's consent page and authorizes the upstream provider. The first MCP call then works with no prompt, and the gateway sends the user's upstream token to the MCP server.

- IdP: Keycloak realm `agw` (`alice` / `alice`), issuer client `agw-issuer`
- Upstream provider stand-in: Keycloak realm `saas`, client `agw-upstream` (`alice` / `alice-saas`)
- Gateway: built-in STS with the OAuth issuer at `http://localhost:8888/oauth-issuer`, consent page on
- MCP server: `echo`; its `whoami` tool shows the token that reached it
- MCP client: MCP Inspector in the steps below; `setup.sh` plays the same client with curl
- Tested in CI: yes (`.github/workflows/authn-examples.yml`)

## Prerequisites

- Docker, [kind](https://kind.sigs.k8s.io/), kubectl, helm, curl, jq, python3, a browser
- Node.js 22.19 or later, for MCP Inspector
- A Solo Enterprise for agentgateway license: `export AGENTGATEWAY_LICENSE_KEY=<key>`
- This line in `/etc/hosts`, so your browser reaches Keycloak by the same name the cluster uses:

  ```
  127.0.0.1 keycloak.keycloak.svc.cluster.local
  ```

- Run the commands from this folder. kind switches your kubectl context to `kind-agw-authn`.

## Steps

1. Create the base with the STS, the OAuth issuer and its consent page.

   ```sh
   ../../common/setup-base.sh --sts --values issuer-values.yaml
   ```

   Expected: the last line is `BASE-READY`. `issuer-values.yaml` sets `KGW_OAUTH_ISSUER_CONFIG`: downstream client `agw-issuer`, `base_url` `http://localhost:8888/oauth-issuer`, MCP Inspector's redirect URIs, and `consent.enabled: true`.

2. In a second terminal, open the port-forwards (Gateway on `localhost:8888`, Keycloak on `localhost:8080`).

   ```sh
   ../../common/port-forward.sh
   ```

   Expected: `Port-forwards running.`

3. In Keycloak, create the issuer's client in realm `agw` (with audience `agw-issuer`) and the upstream provider, realm `saas`.

   ```sh
   AT=$(curl -s http://localhost:8080/realms/master/protocol/openid-connect/token \
     -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r .access_token)
   curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8080/admin/realms/agw/clients \
     -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{
       "clientId":"agw-issuer","secret":"agw-issuer-secret","publicClient":false,"standardFlowEnabled":true,
       "redirectUris":["http://localhost:8888/oauth-issuer/callback/downstream"],
       "protocolMappers":[{"name":"aud-agw-issuer","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper",
         "config":{"included.client.audience":"agw-issuer","access.token.claim":"true","id.token.claim":"true"}}]}'
   curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8080/admin/realms \
     -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{
       "realm":"saas","enabled":true,"sslRequired":"none",
       "clients":[{"clientId":"agw-upstream","secret":"agw-upstream-secret","publicClient":false,"standardFlowEnabled":true,
         "redirectUris":["http://localhost:8888/oauth-issuer/callback/upstream"]}],
       "users":[{"username":"alice","enabled":true,"email":"alice@saas.example.com","emailVerified":true,"firstName":"Alice","lastName":"Saas",
         "credentials":[{"type":"password","value":"alice-saas","temporary":false}]}]}'
   ```

   Expected: `201` twice.

4. Deploy the echo MCP server, the upstream client secret, the backend, the elicitation policy and the routes.

   ```sh
   kubectl create namespace flow-04b
   kubectl -n flow-04b apply -f ../../common/manifests/echo.yaml
   kubectl -n flow-04b create secret generic saas-upstream-oauth --from-literal=client_secret=agw-upstream-secret
   kubectl apply -f flow.yaml
   kubectl -n flow-04b get enterpriseagentgatewaypolicy flow-04b-elicit
   ```

   Expected: `ACCEPTED True`. Compared with [Flow 04](../../flow-04-brokered-elicitation/example/), the backend adds `resourceMetadata` (so clients discover the issuer) and the policy adds a per-backend `consent` override:

   ```yaml
   resourceMetadata:
     agentgateway.dev/issuer-proxy: http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/oauth-issuer
     resource: http://localhost:8888/flow-04b/mcp
     authorizationServers: [ "http://localhost:8888/flow-04b/mcp" ]
   ```

5. Check discovery.

   ```sh
   curl -s -i -X POST http://localhost:8888/flow-04b/mcp | grep -i www-authenticate
   curl -s http://localhost:8888/.well-known/oauth-authorization-server/flow-04b/mcp | jq '{issuer, authorization_endpoint, token_endpoint, registration_endpoint}'
   ```

   Expected: `www-authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/flow-04b/mcp"`, and endpoints under `http://localhost:8888/oauth-issuer`.

6. Connect with MCP Inspector.

   ```sh
   npx -y @modelcontextprotocol/inspector@2.17.0
   ```

   In the Inspector on `http://localhost:6274`, add a `streamable-http` server with the URL `http://localhost:8888/flow-04b/mcp` and turn it on.

   Expected, in the browser:
   - Keycloak realm `agw` sign-in: `alice` / `alice`
   - the gateway's consent page, **Example AI Gateway (SaaS stand-in)**: click **Continue**
   - Keycloak realm `saas` sign-in: `alice` / `alice-saas`
   - back in the Inspector: **Connected**

7. In the Inspector, call the `whoami` tool.

   Expected: `authorization_claims.iss` is `http://keycloak.keycloak.svc.cluster.local:8080/realms/saas`, `azp` `agw-upstream`, `preferred_username` `alice`. The Inspector holds alice's realm `agw` token; only the gateway sees the upstream token.

8. Optional: a user with a valid realm `agw` token but no stored upstream credential.

   ```sh
   TOKEN=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=bob -d password=bob -d scope=openid | jq -r .access_token)
   curl -s -w '\nHTTP %{http_code}\n' -X POST http://localhost:8888/flow-04b/mcp -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
   ```

   Expected: `HTTP 400` with a `url`: the same configuration also serves agents that bring their own token (Flow 04). The backend accepts audience `agentgateway` as well as `agw-issuer` only so this step works.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`. `setup.sh` plays the MCP client with curl (registration, authorization with PKCE `S256` and the `resource` parameter, code exchange) and the browser with `common/browser.py`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-04b
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Set up brokered elicitation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/setup/)
- [MCP consent screen](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/consent-screen/)
- [OAuth issuer settings](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/issuer-settings/)
