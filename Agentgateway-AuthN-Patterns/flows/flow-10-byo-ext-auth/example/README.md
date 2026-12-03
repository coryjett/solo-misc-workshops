# Flow 10 example: bring your own ext auth service

**Shows:** the gateway asks your own authorization service on every request and follows its answer.

- Service: a stock Open Policy Agent (OPA) with the Envoy ext_authz gRPC plugin
- Rule in Rego: `/flow-10/public` for anyone, `/flow-10/admin` only with `x-role: admin`
- On allow, OPA adds `x-authz-by: opa` to the upstream request
- `failureMode: FailClosed`: if the service is down, nothing gets through
- Tested in CI: yes

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3
- `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder

## Steps

1. Create the base (cluster, agentgateway). This flow needs no IdP.

   ```sh
   ../../common/setup-base.sh
   ```

   Expected: `BASE-READY`.

2. In a second terminal, open the port-forward.

   ```sh
   ../../common/port-forward.sh
   ```

3. Deploy the echo backend, OPA, the route and the policy.

   ```sh
   kubectl create namespace flow-10
   kubectl -n flow-10 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-10 rollout status deploy/opa
   kubectl -n flow-10 get enterpriseagentgatewaypolicy flow-10-ext-authz
   ```

   Expected: `ACCEPTED True`.

   The policy, in short:

   ```yaml
   traffic:
     extAuth:
       backendRef: { name: opa, port: 9191 }
       grpc: {}
       failureMode: FailClosed
   ```

4. Call the public path.

   ```sh
   curl -s http://localhost:8888/flow-10/public | jq '.headers["x-authz-by"]'
   ```

   Expected: `"opa"` (HTTP 200).

5. Call the admin path without and with the role.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-10/admin
   curl -s -o /dev/null -w '%{http_code}\n' -H "x-role: admin" http://localhost:8888/flow-10/admin
   ```

   Expected: `403`, then `200`.

6. Stop OPA and call again.

   ```sh
   kubectl -n flow-10 scale deploy/opa --replicas=0
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-10/public
   kubectl -n flow-10 scale deploy/opa --replicas=1
   ```

   Expected: an error code (`403` or `5xx`), not `200`.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-10
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Bring your own ext auth service](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/byo-ext-auth-service/)
