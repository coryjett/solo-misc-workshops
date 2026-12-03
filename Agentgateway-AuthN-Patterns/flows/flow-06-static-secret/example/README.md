# Flow 06 example: static secret to the backend

**Shows:** users sign in at the gateway, and the backend receives one shared credential that the gateway reads from a Kubernetes Secret.

- The user's JWT is checked at the gateway and never reaches the backend
- `backend.auth.secretRef` writes the Secret value as `Authorization: Bearer <value>`
- Every user's request carries the same upstream key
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

3. Deploy the echo backend, the Secret, the route and the policies.

   ```sh
   kubectl create namespace flow-06
   kubectl -n flow-06 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-06 get enterpriseagentgatewaypolicy
   ```

   Expected: `flow-06-jwt` and `flow-06-static-key` both `ACCEPTED True`.

   The backend credential:

   ```yaml
   backend:
     auth:
       secretRef: { name: upstream-api-key }   # key "Authorization" in the Secret
   ```

4. Call as alice, then as bob.

   ```sh
   for u in alice bob; do
     T=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
       -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
       -d username=$u -d password=$u | jq -r .access_token)
     curl -s -H "Authorization: Bearer $T" http://localhost:8888/flow-06/data | jq -r '.headers.authorization'
   done
   ```

   Expected: `Bearer demo-shared-upstream-key` twice. The backend cannot tell the users apart.

5. Call without a token.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-06/data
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
kubectl delete namespace flow-06
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/key/)
