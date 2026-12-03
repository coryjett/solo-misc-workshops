# Flow 10 example: bring your own ext auth service

**Shows:** the gateway asks your own authorization service on every request and follows its answer. The service decides on claims from a token the gateway has already verified, never on a header the client can set.

- Service: a stock Open Policy Agent (OPA) with the Envoy ext_authz gRPC plugin
- Identity: the gateway validates the Keycloak JWT (`jwtAuthentication`, mode `Optional`) before it asks OPA, and sends the verified claims to OPA as `envoy.filters.http.jwt_authn` metadata
- Rule in Rego: `/flow-10/public` and paths below it for anyone; `/flow-10/admin` and paths below it only when the verified token has group `admins`
- Paths match exactly or with a trailing slash (`/flow-10/publicX` is refused); dot segments and encoded dots or slashes are refused
- On allow, OPA adds `x-authz-by: opa` and `x-authz-user: <user>` to the upstream request
- `failureMode: FailClosed`: if the service is down, nothing gets through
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

2. In a second terminal, open the port-forwards (Gateway on `localhost:8888`, Keycloak on `localhost:8080`).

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

   The policy, in short. JWT validation runs before ext_authz, so OPA only ever sees claims the gateway has checked:

   ```yaml
   traffic:
     jwtAuthentication:
       mode: Optional          # no token: anonymous; a token that is present must be valid (else 401)
       providers:
         - issuer: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw
           audiences: [ agentgateway ]
           jwks:
             remote:
               url: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/protocol/openid-connect/certs
     extAuth:
       backendRef: { name: opa, port: 9191 }
       grpc: {}                # no requestMetadata: the verified claims go to OPA as jwt_authn metadata
       failureMode: FailClosed
   ```

   The rule, in short:

   ```rego
   path := split(req.path, "?")[0]
   under(p) if path == p
   under(p) if startswith(path, concat("", [p, "/"]))
   claims := input.attributes.metadata_context.filter_metadata["envoy.filters.http.jwt_authn"].jwt_payload
   allow if { not suspicious; under("/flow-10/public") }
   allow if { not suspicious; under("/flow-10/admin"); "admins" in claims.groups }
   ```

4. Call the public path, then a lookalike path.

   ```sh
   curl -s http://localhost:8888/flow-10/public | jq '.headers["x-authz-by"]'
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-10/publicX
   curl -s -o /dev/null -w '%{http_code}\n' --path-as-is http://localhost:8888/flow-10/public/../admin
   ```

   Expected: `"opa"` (HTTP 200), then `403`, then `403` (or `400` if the gateway refuses the path first).

5. Call the admin path with no token, then with a spoofed role header.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-10/admin
   curl -s -o /dev/null -w '%{http_code}\n' -H "x-role: admin" http://localhost:8888/flow-10/admin
   ```

   Expected: `403`, then `403`. A header the client sets is not an identity.

6. Sign in as bob (group `team-sales`) and alice (group `admins`), and call the admin path with each token.

   ```sh
   tok() { curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=$1 -d password=$1 -d scope=openid | jq -r .access_token; }
   BOB=$(tok bob); ALICE=$(tok alice)
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $BOB" -H "x-role: admin" http://localhost:8888/flow-10/admin
   curl -s -H "Authorization: Bearer $ALICE" http://localhost:8888/flow-10/admin | jq '.headers["x-authz-user"]'
   ```

   Expected: `403` for bob, even with `x-role: admin`; `"alice"` (HTTP 200) for alice. OPA read her name and group from the verified claims. `setup.sh` also sends a self-signed token that claims group `admins`: the gateway refuses it with `401` before OPA is asked.

7. Stop OPA and call again.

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
- [JWT authentication](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/setup/)
