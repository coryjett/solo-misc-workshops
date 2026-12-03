# Flow 13 example: gateway-mediated token exchange

**Shows:** the gateway validates the user's IdP token and exchanges it at its built-in STS, so a plain HTTP API only ever trusts one issuer.

- The client sends its Keycloak token and never calls the STS
- `backend.tokenExchange.mode: ExchangeOnly` on an `EnterpriseAgentgatewayBackend`
- The API gets `iss` the STS and the same `sub`; it verifies with the STS JWKS (`:7777/.well-known/jwks.json`)
- Same mechanism as flow 02b, on an HTTP API instead of an MCP server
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

2. In a second terminal, open the port-forwards; in a third, the STS (only to read its JWKS in step 6).

   ```sh
   ../../common/port-forward.sh
   kubectl -n agentgateway-system port-forward svc/enterprise-agentgateway 7777:7777
   ```

3. Deploy the echo API, the backend, the route and the policies.

   ```sh
   kubectl create namespace flow-13
   kubectl -n flow-13 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-13 get enterpriseagentgatewaypolicy
   ```

   Expected: `flow-13-jwt` and `flow-13-exchange` both `ACCEPTED True`.

4. Sign in as alice.

   ```sh
   UT=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice | jq -r .access_token)
   ```

5. Call the API and look at the token it received.

   ```sh
   curl -s -H "Authorization: Bearer $UT" http://localhost:8888/flow-13/orders | jq -c '.authorization_claims | {iss, sub}'
   ```

   Expected: `iss` is `enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777`, not Keycloak.

6. The keys an API uses to verify that token.

   ```sh
   curl -s http://localhost:7777/.well-known/jwks.json | jq -c '[.keys[].kid]'
   ```

   Expected: a list that contains the `kid` of the token from step 5.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-13
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [About the STS](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/about/)
- [Impersonation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/impersonation/)
