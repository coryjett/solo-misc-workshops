# Flow 02b example: On-Behalf-Of impersonation

**Shows:** the gateway swaps the user's IdP token for an STS-issued token for the same user before the MCP server sees it.

- The client sends only the user's Keycloak token; it never calls the STS
- `backend.tokenExchange.mode: ExchangeOnly` on the MCP backend
- The MCP server gets `iss` the STS, `sub` the user, and no `act` claim
- The user's original token never reaches the MCP server
- Tested in CI: yes

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3
- `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder

## Steps

1. Create the base with the STS and Keycloak.

   ```sh
   ../../common/setup-base.sh --sts
   ```

   Expected: `BASE-READY`.

2. In a second terminal, open the port-forwards.

   ```sh
   ../../common/port-forward.sh
   ```

3. Deploy the echo MCP server, the MCP backend, the route and the policies.

   ```sh
   kubectl create namespace flow-02b
   kubectl -n flow-02b apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-02b get enterpriseagentgatewaypolicy
   ```

   Expected: `flow-02b-jwt` and `flow-02b-impersonation` both `ACCEPTED True`.

   The exchange, in short (the Gateway's parameters set `STS_URI`, see `common/manifests/gateway.yaml`):

   ```yaml
   backend:
     tokenExchange:
       mode: ExchangeOnly
   ```

4. Sign in as alice and call the `whoami` tool.

   ```sh
   UT=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice | jq -r .access_token)
   H=(-H "Authorization: Bearer $UT" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')
   SID=$(curl -s -D - -o /dev/null http://localhost:8888/flow-02b/mcp "${H[@]}" \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}' \
     | grep -i '^mcp-session-id' | awk '{print $2}' | tr -d '\r')
   curl -s http://localhost:8888/flow-02b/mcp "${H[@]}" -H "mcp-session-id: $SID" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
   curl -s http://localhost:8888/flow-02b/mcp "${H[@]}" -H "mcp-session-id: $SID" \
     -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}' \
     | sed -n 's/^data: //p' | jq -r '.result.content[0].text' | jq -c '.authorization_claims | {iss, sub, act}'
   ```

   Expected: `iss` is `enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777`, `sub` is alice's id, `act` is `null`.

5. Call without a token.

   Expected: `401`.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-02b
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Impersonation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/impersonation/)
