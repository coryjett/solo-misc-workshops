# Flow 08 example: API key authentication

**Shows:** callers that cannot do OIDC present an API key that the gateway manages.

- Each key is a Secret with the label `flow-08: api-keys`; the policy finds keys by label
- Add a key: create a Secret. Revoke a key: delete it. No gateway change
- Key metadata (`app`, `group`) reaches the backend as headers the client cannot forge
- The key itself is removed before the request reaches the backend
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

3. Deploy the echo backend, two keys, the route and the policy.

   ```sh
   kubectl create namespace flow-08
   kubectl -n flow-08 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-08 get enterpriseagentgatewaypolicy flow-08-api-keys
   ```

   Expected: `ACCEPTED True`.

   The policy, in short:

   ```yaml
   traffic:
     apiKeyAuthentication:
       mode: Strict
       secretSelector: { matchLabels: { flow-08: api-keys } }
     transformation:
       request:
         set:
           - { name: x-app, value: 'apiKey.app' }
   ```

4. Call without a key, then with an unknown key.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-08/report
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer demo-key-unknown-9999" http://localhost:8888/flow-08/report
   ```

   Expected: `401` twice.

5. Call with the reporting app's key and a forged `x-app` header.

   ```sh
   curl -s -H "Authorization: Bearer demo-key-reporting-0001" -H "x-app: spoofed" http://localhost:8888/flow-08/report \
     | jq '.headers | {authorization, "x-app", "x-group"}'
   ```

   Expected: `authorization: null`, `x-app: reporting-app`, `x-group: analytics`.

6. Revoke the support bot's key.

   ```sh
   kubectl -n flow-08 delete secret key-support-bot
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer demo-key-support-0002" http://localhost:8888/flow-08/report
   ```

   Expected: `401` within a few seconds.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml --ignore-not-found
kubectl delete namespace flow-08
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [API key auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/apikey/)
