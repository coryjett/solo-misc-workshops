# Flow 15 example: OAuth token exchange at your IdP

**Shows:** the gateway exchanges the user's token at an external authorization server (RFC 8693) for a token scoped to the backend.

- Local stand-in: Keycloak (standard token exchange) plays the authorization server
- `backend.auth.oauthTokenExchange`: token endpoint, `grantType: TokenExchange`, `audiences`, client auth from a Secret
- The backend gets `aud: downstream-api`, `azp: agw-exchanger` (the gateway's client), the same `sub`
- The user's original token never reaches the backend
- Tested in CI: yes

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3
- `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder

## Steps

1. Create the base (cluster, agentgateway, Keycloak).

   ```sh
   ../../common/setup-base.sh --keycloak
   ```

   Expected: `BASE-READY`. Realm `agw` has the client `agw-exchanger` with standard token exchange enabled.

2. In a second terminal, open the port-forwards.

   ```sh
   ../../common/port-forward.sh
   ```

3. Deploy the echo backend, the token endpoint backend, the route and the policies.

   ```sh
   kubectl create namespace flow-15
   kubectl -n flow-15 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-15 get enterpriseagentgatewaypolicy
   ```

   Expected: `flow-15-jwt` and `flow-15-token-exchange` both `ACCEPTED True`.

   The exchange, in short:

   ```yaml
   backend:
     auth:
       oauthTokenExchange:
         backendRef: { group: enterpriseagentgateway.solo.io, kind: EnterpriseAgentgatewayBackend, name: keycloak-token-endpoint }
         path: /realms/agw/protocol/openid-connect/token
         grantType: TokenExchange
         audiences: [ downstream-api ]
         clientAuth: { clientId: agw-exchanger, method: ClientSecretBasic, secretRef: { name: exchanger-client, key: clientSecret } }
   ```

4. Sign in as alice and call.

   ```sh
   UT=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=exchange-app -d client_secret=exchange-app-secret \
     -d username=alice -d password=alice | jq -r .access_token)
   curl -s -H "Authorization: Bearer $UT" http://localhost:8888/flow-15/accounts | jq -c '.authorization_claims | {aud, azp, sub}'
   ```

   Expected: `aud` is `downstream-api`, `azp` is `agw-exchanger`, `sub` is alice's id.

   - The demo client `exchange-app` issues tokens without a `may_act` claim.
   - Keycloak refuses a standard exchange of a token that carries a delegation claim, so a token from `agw-client` (which adds `may_act` for flow 02a) returns `400` here.

5. Call without a token.

   Expected: `401`, and no call to Keycloak.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-15
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Standard token exchange (RFC 8693)](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/standard/)
