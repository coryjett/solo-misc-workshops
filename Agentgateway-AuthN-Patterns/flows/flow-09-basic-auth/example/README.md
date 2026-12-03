# Flow 09 example: basic auth

**Shows:** HTTP basic auth at the gateway, for legacy clients that can only send a user name and password.

- Users are htpasswd entries (APR1 or bcrypt hashes) in the policy
- A request without valid credentials gets `401` and a `Basic realm="flow-09"` challenge
- The credentials are removed before the request reaches the backend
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

3. Deploy the echo backend, the route and the policy.

   ```sh
   kubectl create namespace flow-09
   kubectl -n flow-09 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-09 get enterpriseagentgatewaypolicy flow-09-basic
   ```

   Expected: `ACCEPTED True`.

   The policy, in short (make your own entry with `htpasswd -nbm <user> <password>`):

   ```yaml
   traffic:
     basicAuthentication:
       mode: Strict
       realm: flow-09
       users:
         - "ops:$apr1$flow09ab$Gk.eeAfn58jgmUpsqevJf1"
   ```

4. Call without credentials.

   ```sh
   curl -s -D - -o /dev/null http://localhost:8888/flow-09/status | grep -iE '^HTTP|^www-authenticate'
   ```

   Expected: `HTTP/1.1 401` and `www-authenticate: Basic realm="flow-09"`.

5. Call with a wrong password, then the right one.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' -u ops:wrong http://localhost:8888/flow-09/status
   curl -s -u ops:ops-demo-pass http://localhost:8888/flow-09/status | jq '.headers.authorization'
   ```

   Expected: `401`, then `null` (HTTP 200, and the backend got no credentials).

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-09
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Basic auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/basic/)
