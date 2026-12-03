# Flow 18 example: the gateway signs a JWT for the backend

**Shows:** the gateway mints a fresh, short-lived JWT with your private key on every request to the backend.

- For upstreams that accept only key-pair JWTs and no static credential
- `backend.auth.jwtSign`: key from a Secret, algorithm, `kid`, static claims, `ttl`
- The gateway sets `iat` and `exp` itself (`exp - iat` is the ttl plus a 10 s backdate)
- The token replaces whatever the client sent in `Authorization`
- Tested in CI: yes, including a signature check with the public key

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3, openssl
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

3. Make an EC P-256 key pair and store the private key in a Secret.

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signing-key.pem
   openssl pkey -in signing-key.pem -pubout -out signing-pub.pem
   kubectl create namespace flow-18
   kubectl -n flow-18 create secret generic flow-18-signing-key --from-file=signingKey=signing-key.pem
   ```

4. Deploy the echo backend, the route and the policy.

   ```sh
   kubectl -n flow-18 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-18 get enterpriseagentgatewaypolicy flow-18-jwt-sign
   ```

   Expected: `ACCEPTED True`.

   The policy, in short:

   ```yaml
   backend:
     auth:
       jwtSign:
         signingKeyRef: { name: flow-18-signing-key }
         alg: ES256
         kid: flow-18-key
         claims: { iss: agentgateway-flow-18, sub: svc-reporting, aud: https://warehouse.example.com }
         ttl: 60s
   ```

5. Call the route and look at the token the backend received.

   ```sh
   TOK=$(curl -s http://localhost:8888/flow-18/query | jq -r .headers.authorization | sed 's/^Bearer //')
   echo "$TOK" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null; echo
   ```

   Expected: `{"aud":"https://warehouse.example.com","iss":"agentgateway-flow-18","sub":"svc-reporting","iat":...,"exp":...}` with `exp - iat = 70`.

6. Verify the signature with the public key.

   ```sh
   python3 verify_es256.py "$TOK" signing-pub.pem
   ```

   Expected: `signature OK`.

7. Call again: each request gets a new token (nothing is cached).

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-18
rm -f signing-key.pem signing-pub.pem
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Signed JWT (jwtSign)](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/jwt-sign/)
