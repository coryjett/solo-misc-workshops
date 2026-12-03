# Flow 05 example: JWT passthrough

**Shows:** the gateway validates the user's JWT and then forwards that same JWT to a backend that checks it again.

- A JWT policy removes the token it validated, by default
- `backend.auth.passthrough` puts the validated token back on the backend request
- Two routes side by side: `/flow-05/strip` (no passthrough) and `/flow-05/pass`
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

3. Deploy the echo backend, the two routes and the policies.

   ```sh
   kubectl create namespace flow-05
   kubectl -n flow-05 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-05 get enterpriseagentgatewaypolicy
   ```

   Expected: `flow-05-jwt` and `flow-05-passthrough` both `ACCEPTED True`.

   The passthrough policy:

   ```yaml
   backend:
     auth:
       passthrough: {}
   ```

4. Get a token for alice.

   ```sh
   TOKEN=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice -d scope=openid | jq -r .access_token)
   ```

5. Call the route without passthrough.

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8888/flow-05/strip | jq '.headers.authorization'
   ```

   Expected: `null`. The gateway checked the token and removed it.

6. Call the route with passthrough.

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8888/flow-05/pass | jq -r '.headers.authorization' | cut -c1-30
   ```

   Expected: `Bearer eyJ...`, the same token alice sent.

7. Call without a token.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-05/pass
   ```

   Expected: `401`.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-05
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/key/)
