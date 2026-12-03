# Flow 20 example: browser sign-in at the gateway

**Shows:** the gateway runs the OIDC authorization code flow for a browser, so the app behind it needs no sign-in code.

- No session: `302` to Keycloak's sign-in page
- After sign-in: the gateway's ext-auth service exchanges the code and keeps the session (Redis, cookie `flow-20-session`)
- The app receives the user's ID token in `x-id-token`
- Local stand-in: Keycloak realm `agw`, client `agw-client`
- Tested in CI: yes, with `common/browser.py` as the browser

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3, a web browser
- `export AGENTGATEWAY_LICENSE_KEY=<key>`
- This line in `/etc/hosts`, so your browser reaches Keycloak by the issuer's name:

  ```
  127.0.0.1 keycloak.keycloak.svc.cluster.local
  ```

- Run the commands from this folder

## Steps

1. Create the base (cluster, agentgateway, Keycloak).

   ```sh
   ../../common/setup-base.sh --keycloak
   ```

   Expected: `BASE-READY`.

2. In a second terminal, open the port-forwards (Gateway `localhost:8888`, Keycloak `localhost:8080`).

   ```sh
   ../../common/port-forward.sh
   ```

3. Deploy the echo app, the AuthConfig, the route and the policy.

   ```sh
   kubectl create namespace flow-20
   kubectl -n flow-20 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-20 get enterpriseagentgatewaypolicy flow-20-oidc
   ```

   Expected: `ACCEPTED True`.

   The sign-in, in short:

   ```yaml
   oauth2:
     oidcAuthorizationCode:
       appUrl: http://localhost:8888
       callbackPath: /flow-20/callback
       clientId: agw-client
       issuerUrl: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/
       session: { cookieOptions: { notSecure: true }, redis: { cookieName: flow-20-session, options: { host: ext-cache-enterprise-agentgateway.agentgateway-system.svc.cluster.local:6379 } } }
       headers: { idTokenHeader: x-id-token }
   ```

4. Request the app without a session.

   ```sh
   curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' http://localhost:8888/flow-20/app
   ```

   Expected: `302 http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/protocol/openid-connect/auth?...`.

5. Open `http://localhost:8888/flow-20/app` in your browser and sign in as `alice` / `alice`.

   Expected: the echo app's JSON. Its `headers.x-id-token` is alice's ID token. Reload: no new sign-in.

   Without a browser: `python3 ../../common/browser.py http://localhost:8888/flow-20/app --user alice --password alice | jq .status` prints `200`.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-20
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Authorization code](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/authorization-code/)
