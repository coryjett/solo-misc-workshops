# Flow 02a example: On-Behalf-Of delegation

**Shows:** an agent swaps the user's token and its own identity for one delegated token at the gateway's STS, and the gateway admits a call only when an agent acts for the user.

- The agent calls the STS itself (RFC 8693): subject = user token, actor = the agent's ServiceAccount token
- Delegated token: `iss` the STS, `sub` the user, `act.sub` the agent
- The STS refuses unless the user's token names the agent in `may_act` (Keycloak adds it from alice's group)
- The gateway trusts the STS issuer and requires `jwt.act` on this route; the user's own token gets `403`
- Tested in CI: yes

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3
- `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder

## Steps

1. Create the base with the STS (`common/values/sts.yaml`) and Keycloak.

   ```sh
   ../../common/setup-base.sh --sts
   ```

   Expected: `BASE-READY`. The controller Service now has port 7777.

2. In a second terminal, open the port-forwards, and in a third, the STS.

   ```sh
   ../../common/port-forward.sh
   kubectl -n agentgateway-system port-forward svc/enterprise-agentgateway 7777:7777
   ```

3. Deploy the echo backend, two agent ServiceAccounts, the route and the policy.

   ```sh
   kubectl create namespace flow-02a
   kubectl -n flow-02a apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-02a get enterpriseagentgatewaypolicy flow-02a-delegated-only
   ```

   Expected: `ACCEPTED True`.

4. Alice signs in. Her token names the agent.

   ```sh
   UT=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice | jq -r .access_token)
   echo "$UT" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq -c .may_act
   ```

   Expected: `{"sub":"system:serviceaccount:flow-02a:research-agent"}`.

5. Act as the agent: get its token, and exchange both at the STS.

   ```sh
   AT=$(kubectl -n flow-02a create token research-agent --duration=10m)
   DT=$(curl -s http://localhost:7777/oauth2/token \
     -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
     --data-urlencode "subject_token=$UT" -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
     --data-urlencode "actor_token=$AT" -d actor_token_type=urn:ietf:params:oauth:token-type:jwt \
     -d audience=agentgateway | jq -r .access_token)
   echo "$DT" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq -c '{iss, sub, act}'
   ```

   Expected: `iss` is `enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777`, `sub` is alice's id, `act.sub` is `system:serviceaccount:flow-02a:research-agent`.

6. Call the gateway with the delegated token, then with alice's own token.

   ```sh
   curl -s -H "Authorization: Bearer $DT" http://localhost:8888/flow-02a/data | jq -c .authorization_claims.act
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $UT" http://localhost:8888/flow-02a/data
   ```

   Expected: the backend sees `act`, then `403` for the user token alone.

7. Try an agent the user did not name (`ops-agent`), or a user without `may_act` (bob).

   Expected: the STS answers with an `error` and issues no token.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-02a
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [OBO delegation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/delegation/)
- [About the STS](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/about/)
