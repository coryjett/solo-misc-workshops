# Flow 04 example: brokered elicitation for an agent with its own token

**Shows:** a headless agent calls the gateway with the user's IdP token. The first call returns a link; the user signs in at the upstream provider once; from then on the gateway sends the user's upstream token to the MCP server.

- Agent's token: JWT from Keycloak realm `agw` (`alice` / `alice`, `bob` / `bob`), password grant as the agent's own login
- Upstream provider stand-in: Keycloak realm `saas`, client `agw-upstream` (users `alice` / `alice-saas`, `bob` / `bob-saas`)
- Gateway: built-in STS with the OAuth issuer at `http://localhost:8888/oauth-issuer`; the STS stores each user's upstream token
- MCP server: `echo`; its `whoami` tool shows the token that reached it
- Tested in CI: yes (`.github/workflows/authn-examples.yml`)

## Prerequisites

- Docker, [kind](https://kind.sigs.k8s.io/), kubectl, helm, curl, jq, python3, a browser
- A Solo Enterprise for agentgateway license: `export AGENTGATEWAY_LICENSE_KEY=<key>`
- This line in `/etc/hosts`, so your browser reaches Keycloak by the same name the cluster uses:

  ```
  127.0.0.1 keycloak.keycloak.svc.cluster.local
  ```

- Run the commands from this folder. kind switches your kubectl context to `kind-agw-authn`.

## Steps

1. Create the base with the STS and the OAuth issuer.

   ```sh
   ../../common/setup-base.sh --sts --values issuer-values.yaml
   ```

   Expected: the last line is `BASE-READY`. `issuer-values.yaml` sets the issuer URL and `controller.extraEnv.KGW_OAUTH_ISSUER_CONFIG` (downstream client, `gateway_config.base_url`, allowed client redirect URIs).

2. In a second terminal, open the port-forwards (Gateway on `localhost:8888`, Keycloak on `localhost:8080`).

   ```sh
   ../../common/port-forward.sh
   ```

   Expected: `Port-forwards running.`

3. In Keycloak, create the issuer's client in realm `agw` and the upstream provider, realm `saas`.

   ```sh
   AT=$(curl -s http://localhost:8080/realms/master/protocol/openid-connect/token \
     -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r .access_token)
   curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8080/admin/realms/agw/clients \
     -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{
       "clientId":"agw-issuer","secret":"agw-issuer-secret","publicClient":false,"standardFlowEnabled":true,
       "redirectUris":["http://localhost:8888/oauth-issuer/callback/downstream"]}'
   curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8080/admin/realms \
     -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{
       "realm":"saas","enabled":true,"sslRequired":"none",
       "clients":[{"clientId":"agw-upstream","secret":"agw-upstream-secret","publicClient":false,"standardFlowEnabled":true,
         "redirectUris":["http://localhost:8888/oauth-issuer/callback/upstream"]}],
       "users":[
         {"username":"alice","enabled":true,"email":"alice@saas.example.com","emailVerified":true,"firstName":"Alice","lastName":"Saas",
          "credentials":[{"type":"password","value":"alice-saas","temporary":false}]},
         {"username":"bob","enabled":true,"email":"bob@saas.example.com","emailVerified":true,"firstName":"Bob","lastName":"Saas",
          "credentials":[{"type":"password","value":"bob-saas","temporary":false}]}]}'
   ```

   Expected: `201` twice.

4. Deploy the echo MCP server, the upstream client secret, the backend, the elicitation policy and the routes `/flow-04/mcp` and `/oauth-issuer`.

   ```sh
   kubectl create namespace flow-04
   kubectl -n flow-04 apply -f ../../common/manifests/echo.yaml
   kubectl -n flow-04 create secret generic saas-upstream-oauth --from-literal=client_secret=agw-upstream-secret
   kubectl apply -f flow.yaml
   kubectl -n flow-04 get enterpriseagentgatewaypolicy flow-04-elicit
   ```

   Expected: `ACCEPTED True`. The policy, in short:

   ```yaml
   backend:
     entElicitation:
       brokered:
         mcpResourcePath: /flow-04/mcp
         chainedAuth:
           oauth:
             clientId: agw-upstream
             clientSecretRef: { name: saas-upstream-oauth }
             authorizeUrl: http://keycloak.keycloak.svc.cluster.local:8080/realms/saas/protocol/openid-connect/auth
             accessTokenUrl: http://keycloak.keycloak.svc.cluster.local:8080/realms/saas/protocol/openid-connect/token
             scopes: [ openid, profile ]
     entTokenExchange:
       solo:
         elicitation: {}
   ```

5. The agent gets alice's token and opens an MCP session.

   ```sh
   TOKEN=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice -d scope=openid | jq -r .access_token)
   INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"local-agent","version":"1"}}}'
   curl -s -w '\nHTTP %{http_code}\n' -X POST http://localhost:8888/flow-04/mcp -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d "$INIT"
   ```

   Expected: `HTTP 400` and `{"url":"http://keycloak.keycloak.svc.cluster.local:8080/realms/saas/protocol/openid-connect/auth?client_id=agw-upstream&redirect_uri=http%3A%2F%2Flocalhost%3A8888%2Foauth-issuer%2Fcallback%2Fupstream&..."}`. This 400 is specific to agentgateway, not an MCP elicitation: the agent must show the URL to the user.

6. Open the URL in your browser and sign in as `alice` / `alice-saas` (the realm `saas` password).

   Expected: the gateway page **Authorization complete**.

7. The agent retries: initialize, then call `whoami`.

   ```sh
   curl -s -D h.txt -o /dev/null -X POST http://localhost:8888/flow-04/mcp -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d "$INIT"
   H=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
      -H "mcp-session-id: $(grep -i '^mcp-session-id:' h.txt | awk '{print $2}' | tr -d '\r')")
   curl -s -o /dev/null http://localhost:8888/flow-04/mcp "${H[@]}" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
   curl -s http://localhost:8888/flow-04/mcp "${H[@]}" -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}' \
     | sed -n 's/^data: //p' | jq -r '.result.content[0].text' | jq '.authorization_claims | {iss, azp, preferred_username}'
   ```

   Expected: `iss` `http://keycloak.keycloak.svc.cluster.local:8080/realms/saas`, `azp` `agw-upstream`, `preferred_username` `alice`. The agent never holds the upstream token.

8. Repeat step 5 with bob's token (`username=bob -d password=bob`).

   Expected: `HTTP 400` with a new URL. Credentials are stored per user (the `sub` of the agent's token) and per backend.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`. `setup.sh` does the browser sign-in of step 6 with `common/browser.py`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-04
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Set up brokered elicitation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/setup/)
- [Agent (upstream-only)](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/agent/)
- [OAuth issuer settings](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/issuer-settings/)
