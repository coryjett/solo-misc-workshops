# Flow 03 example: connectors, one SaaS credential per user

**Shows:** each user connects their own SaaS account once. After that, the gateway sends that user's own SaaS token to the MCP server. A user who has not connected gets a link instead of an error.

- Agent's identity: JWT from Keycloak realm `agw` (`alice`, `bob`)
- SaaS stand-in: a second Keycloak realm, `saas`, with OAuth client `agw-connector` (users `alice` / `alice-saas`, `bob` / `bob-saas`)
- Identity service: stores each grant encrypted in PostgreSQL; the Connectors page is in the agentgateway UI
- MCP server: `echo`; its `whoami` tool shows the token that reached it
- Backend `flow-03-tools`: target `saas` (connector) and target `open` (no connector), same server
- Tested in CI: yes (`.github/workflows/authn-examples.yml`). CI replaces the **Connect** click with the same API calls the page makes.

## Prerequisites

- Docker, [kind](https://kind.sigs.k8s.io/), kubectl, helm, curl, jq, python3, a browser
- A Solo Enterprise for agentgateway license: `export AGENTGATEWAY_LICENSE_KEY=<key>`
- This line in `/etc/hosts`, so your browser reaches Keycloak by the same name the cluster uses:

  ```
  127.0.0.1 keycloak.keycloak.svc.cluster.local
  ```

- Run the commands from this folder. kind switches your kubectl context to `kind-agw-authn`.

## Steps

1. Create the base: kind cluster, Solo Enterprise for agentgateway v2026.12.0, the shared Gateway `agw` and Keycloak.

   ```sh
   ../../common/setup-base.sh --keycloak
   ```

   Expected: the last line is `BASE-READY`.

2. Create the identity service's database (test PostgreSQL), its URL Secret, and the UI backend's client secret. Then add the identity service and the Connectors page to the install.

   ```sh
   kubectl apply -f identity.yaml
   kubectl -n identity-db rollout status deploy/postgres
   ../../common/setup-base.sh --identity
   kubectl apply -f identity-config.yaml
   kubectl -n agentgateway-system get enterpriseidentityconfig default
   ```

   Expected: `ACCEPTED True`, `STOREREADY True`, `CRYPTOREADY True` (allow about 30 seconds). `--identity` applies `../../common/values/identity.yaml`: `identity.enabled`, and the UI with `features.connectors` and Keycloak sign-in.

3. In a second terminal, open the port-forwards: Gateway `localhost:8888`, Keycloak `localhost:8080`. In a third, the UI on `localhost:8090`.

   ```sh
   ../../common/port-forward.sh
   ```

   ```sh
   kubectl -n agentgateway-system port-forward svc/enterprise-agentgateway-ui 8090:80
   ```

   Expected: `Port-forwards running.` and `Forwarding from 127.0.0.1:8090`.

4. Create the SaaS stand-in: realm `saas`, client `agw-connector` with redirect URI `http://localhost:8090/api/connectors/v1/callback`, and two users.

   ```sh
   AT=$(curl -s http://localhost:8080/realms/master/protocol/openid-connect/token \
     -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r .access_token)
   curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8080/admin/realms \
     -H "Authorization: Bearer $AT" -H 'Content-Type: application/json' -d '{
       "realm":"saas","enabled":true,"sslRequired":"none",
       "clients":[{"clientId":"agw-connector","secret":"agw-connector-secret","publicClient":false,
         "standardFlowEnabled":true,"redirectUris":["http://localhost:8090/api/connectors/v1/callback"]}],
       "users":[
         {"username":"alice","enabled":true,"email":"alice@saas.example.com","emailVerified":true,"firstName":"Alice","lastName":"Saas",
          "credentials":[{"type":"password","value":"alice-saas","temporary":false}]},
         {"username":"bob","enabled":true,"email":"bob@saas.example.com","emailVerified":true,"firstName":"Bob","lastName":"Saas",
          "credentials":[{"type":"password","value":"bob-saas","temporary":false}]}]}'
   ```

   Expected: `201`.

5. Deploy the echo MCP server, the connector's client secret, the backend, the route `/flow-03/mcp` and the JWT policy.

   ```sh
   kubectl create namespace flow-03
   kubectl -n flow-03 apply -f ../../common/manifests/echo.yaml
   kubectl -n flow-03 create secret generic saas-oauth-client --from-literal=client_secret=agw-connector-secret
   kubectl apply -f flow.yaml
   kubectl -n agentgateway-system get enterpriseidentityconfig default
   ```

   Expected: `CONNECTORSREADY True`. The connector, in short:

   ```yaml
   policies:
     entConnector:
       displayName: SaaS stand-in
       oauth:
         authorizeUrl: http://keycloak.keycloak.svc.cluster.local:8080/realms/saas/protocol/openid-connect/auth
         tokenEndpoint: { url: http://keycloak.keycloak.svc.cluster.local:8080/realms/saas/protocol/openid-connect/token }
         client:
           static:
             clientId: agw-connector
             auth: { method: client_secret_post, clientSecretRef: { name: saas-oauth-client } }
         scopes: [ openid, profile ]
   ```

6. Get alice's token, open an MCP session and call both targets.

   ```sh
   TOKEN=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice -d scope=openid | jq -r .access_token)
   MCP=http://localhost:8888/flow-03/mcp
   curl -s -D h.txt $MCP -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -H 'Accept: application/json, text/event-stream' \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"url":{}}},"clientInfo":{"name":"curl","version":"1"}}}' \
     | sed -n 's/^data: //p' | jq -r .result.instructions
   H=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
      -H "mcp-session-id: $(grep -i '^mcp-session-id:' h.txt | awk '{print $2}' | tr -d '\r')" -H 'mcp-protocol-version: 2025-11-25')
   curl -s -o /dev/null $MCP "${H[@]}" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
   curl -s $MCP "${H[@]}" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | sed -n 's/^data: //p' | jq -c '[.result.tools[].name]'
   curl -s $MCP "${H[@]}" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"saas_whoami","arguments":{}}}' | sed -n 's/^data: //p' | jq .error
   ```

   Expected:
   - instructions: `SaaS stand-in requires authorization: http://localhost:8090/connectors?audience=solo-connector%3A%2F%2F...%2Fflow-03-tools%2Fsaas`
   - tools: `["open_whoami"]` (the unconnected target's tools are left out)
   - the call: error `-32042` with a URL-mode elicitation whose `url` is the same grant link

7. Connect: open the grant link in your browser, sign in to the UI as `alice` / `alice`, click **Connect** on the highlighted row, then sign in to the SaaS stand-in as `alice` / `alice-saas`.

   Expected: back on the Connectors page, the row shows **Authorized**. The API says the same:

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8090/api/connectors/v1/grants | jq -c '.[] | {section: .target.section, status}'
   ```

   Expected: `{"section":"saas","status":"authorized"}`.

8. Start a new session (the old one cannot add the target) and call `saas_whoami`. Repeat the `initialize` and `H=(...)` lines of step 6, then:

   ```sh
   curl -s $MCP "${H[@]}" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"saas_whoami","arguments":{}}}' \
     | sed -n 's/^data: //p' | jq -r '.result.content[0].text' | jq '.authorization_claims | {iss, azp, preferred_username}'
   ```

   Expected: `iss` `http://keycloak.keycloak.svc.cluster.local:8080/realms/saas`, `azp` `agw-connector`, `preferred_username` `alice`. The MCP server got alice's SaaS token, not her realm `agw` token.

9. Bob has not connected. Get his token (step 6, `username=bob -d password=bob`) and repeat the call.

   Expected: error `-32042` with the grant link. Connecting is per user and per target.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`.

`setup.sh` does step 7 without a browser, with the three calls the Connectors page makes:

- `POST /api/connectors/v1/grants` with the target's `audience`: returns a `state`
- `GET /api/connectors/v1/authorize?state=...` (`Accept: application/json`): returns the provider URL and sets a binding cookie
- the provider sign-in (`common/browser.py`), then `GET` the callback URL with that cookie: `302` to `...status=authorized`

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-03
kubectl delete -f identity-config.yaml
kubectl delete -f identity.yaml
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Not shown here

- The NetworkPolicy that limits the identity service's port 7778 to the proxies and the UI. Add it in any shared cluster; see the identity service setup guide.
- Backups of the KEK Secret `enterprise-agentgateway-identity-kek` and the database.

## Docs

- [Set up the identity service](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/install/identity-service/setup/)
- [Add a connector to a backend](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/connectors/configure/)
- [Authorize and use connectors](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/connectors/use/)
