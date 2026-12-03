# Flow 07 example: claim-based mapping

**Shows:** the gateway validates the user's JWT, then uses its claims to decide what the backend gets.

- Upstream key chosen by the user's group: engineering key or sales key
- `x-user-id` and `x-team` set from the validated token; a client's own `x-user-id` is overwritten
- An authorization rule admits only known teams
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

3. Deploy the echo backend, the route and the policy.

   ```sh
   kubectl create namespace flow-07
   kubectl -n flow-07 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-07 get enterpriseagentgatewaypolicy flow-07-jwt-and-mapping
   ```

   Expected: `ACCEPTED True`.

   The mapping, in short:

   ```yaml
   transformation:
     request:
       set:
         - name: authorization
           value: "'team-engineering' in jwt.groups ? 'Bearer demo-engineering-key' : 'Bearer demo-sales-key'"
         - name: x-user-id
           value: "jwt.preferred_username"
   ```

4. Call as alice (team-engineering) with a forged `x-user-id`.

   ```sh
   A=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice | jq -r .access_token)
   curl -s -H "Authorization: Bearer $A" -H "x-user-id: spoofed" http://localhost:8888/flow-07/data \
     | jq '.headers | {authorization, "x-user-id", "x-team"}'
   ```

   Expected: `Bearer demo-engineering-key`, `x-user-id: alice`, `x-team: engineering`.

5. Call as bob (team-sales).

   ```sh
   B=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=bob -d password=bob | jq -r .access_token)
   curl -s -H "Authorization: Bearer $B" http://localhost:8888/flow-07/data | jq '.headers | {authorization, "x-team"}'
   ```

   Expected: `Bearer demo-sales-key`, `x-team: sales`.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-07
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Transformations](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/traffic-management/transformations/)
- [JWT auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/setup/)
