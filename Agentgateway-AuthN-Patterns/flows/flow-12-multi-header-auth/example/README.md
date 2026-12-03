# Flow 12 example: two credentials in two headers

**Shows:** one request carries two credentials, and the gateway requires both.

- `Authorization: Bearer <user JWT>`: who the user is (Keycloak realm `agw`)
- `x-api-key: <app key>`: which application calls (gateway-managed API key)
- Either one alone, or both swapped: `401`
- The backend gets neither credential, only `x-user-id` and `x-app` set by the gateway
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

   Expected: `BASE-READY`.

2. In a second terminal, open the port-forwards.

   ```sh
   ../../common/port-forward.sh
   ```

3. Deploy the echo backend, the app key, the route and the policy.

   ```sh
   kubectl create namespace flow-12
   kubectl -n flow-12 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-12 get enterpriseagentgatewaypolicy flow-12-two-credentials
   ```

   Expected: `ACCEPTED True`.

   The policy, in short:

   ```yaml
   traffic:
     jwtAuthentication:          # Authorization header (default location)
       mode: Strict
       providers: [ ... Keycloak realm agw ... ]
     apiKeyAuthentication:
       mode: Strict
       location: { header: { name: x-api-key } }
       secretSelector: { matchLabels: { flow-12: app-keys } }
   ```

4. Get a user token.

   ```sh
   T=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice | jq -r .access_token)
   KEY=demo-app-key-portal-0001
   ```

5. Send one credential at a time.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $T" http://localhost:8888/flow-12/data
   curl -s -o /dev/null -w '%{http_code}\n' -H "x-api-key: $KEY" http://localhost:8888/flow-12/data
   ```

   Expected: `401` twice.

6. Send both.

   ```sh
   curl -s -H "Authorization: Bearer $T" -H "x-api-key: $KEY" http://localhost:8888/flow-12/data \
     | jq '.headers | {authorization, "x-api-key", "x-user-id", "x-app"}'
   ```

   Expected: `authorization: null`, `x-api-key: null`, `x-user-id: alice`, `x-app: portal-app`.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-12
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [JWT auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/setup/)
- [API key auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/apikey/)
