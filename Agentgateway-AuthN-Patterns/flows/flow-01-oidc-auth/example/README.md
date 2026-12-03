# Flow 01 example: OIDC sign-in, JWT checked at the gateway

**Shows:** the client gets a JWT from the IdP and sends it as a bearer token. The gateway checks it before any backend sees the request.

- IdP: Keycloak realm `agw` (local stand-in for Entra ID, Okta and others)
- Gateway check: signature (remote JWKS), issuer, audience `agentgateway`, expiry
- Backend: `echo`, which reports the request it received
- Tested in CI: yes (`.github/workflows/authn-examples.yml`)

## Prerequisites

- Docker, [kind](https://kind.sigs.k8s.io/), kubectl, helm, curl, jq, python3
- A Solo Enterprise for agentgateway license: `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder. kind switches your kubectl context to `kind-agw-authn`.

## Steps

1. Create the base: kind cluster `agw-authn`, Solo Enterprise for agentgateway v2026.12.0, the shared Gateway `agw` and Keycloak.

   ```sh
   ../../common/setup-base.sh --keycloak
   ```

   Expected: the last line is `BASE-READY`.

2. In a second terminal, open the port-forwards (Gateway on `localhost:8888`, Keycloak on `localhost:8080`).

   ```sh
   ../../common/port-forward.sh
   ```

   Expected: `Port-forwards running.`

3. Deploy the echo backend, the route `/flow-01` and the JWT policy.

   ```sh
   kubectl create namespace flow-01
   kubectl -n flow-01 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-01 get enterpriseagentgatewaypolicy flow-01-jwt
   ```

   Expected: `ACCEPTED True` for `flow-01-jwt`.

   The policy, in short:

   ```yaml
   traffic:
     jwtAuthentication:
       mode: Strict
       providers:
         - issuer: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw
           audiences: [ agentgateway ]
           jwks:
             remote:
               url: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/protocol/openid-connect/certs
   ```

4. Call without a token.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-01/hello
   ```

   Expected: `401`.

5. Sign in as alice (the password grant stands in for the app's browser sign-in) and call with her token.

   ```sh
   TOKEN=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice -d scope=openid | jq -r .access_token)
   curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8888/flow-01/hello | jq '{user: .headers["x-user"], issuer: .headers["x-issuer"], token_forwarded: (.headers | has("authorization"))}'
   ```

   Expected: HTTP 200, `user: "alice"`, issuer `http://keycloak.keycloak.svc.cluster.local:8080/realms/agw`, and `token_forwarded: false`. The gateway strips the bearer token after it validates it; the policy's transformation passes the verified identity on as headers instead.

6. Call with a forged token (right issuer, wrong signature).

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer not.a.jwt" http://localhost:8888/flow-01/hello
   ```

   Expected: `401`. `setup.sh` also sends an HS256 token with the right issuer and audience: `401`.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-01
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [JWT auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/setup/)
