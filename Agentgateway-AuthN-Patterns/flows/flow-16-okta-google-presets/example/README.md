# Flow 16 example: Okta and Google token exchange presets

**Shows:** the gateway exchanges the user's token at the IdP for a token scoped to the backend, with a preset that knows the IdP's endpoint and grant. The backend never sees the user's original token.

- Part A, Okta: `entTokenExchange.okta`, on-behalf-of token exchange at an Okta custom authorization server. `setup.sh` runs this part.
- Part B, Google: `entTokenExchange.google`, the Google Security Token Service (STS) with workload identity federation. README only.
- Backend: `echo`, which reports the token it received
- Tested in CI: only when the Okta secrets are set; otherwise SKIP.

_Unverified: needs an Okta org with the on-behalf-of token exchange feature (the free Integrator plan lacks it) for part A, and a Google Cloud project for part B. The steps follow the API reference and the Okta and Google docs; CI has not run them without those accounts._

## Prerequisites

- Docker, [kind](https://kind.sigs.k8s.io/), kubectl, helm, curl, jq, python3
- A Solo Enterprise for agentgateway license: `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder. kind switches your kubectl context to `kind-agw-authn`.
- Okta, set up as in the [Okta docs](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/okta/), step 1:
  - a custom authorization server with audience `api://agentgateway-backend` and a scope `backend.read`
  - an API Services app for the gateway with the Token Exchange grant (client ID and secret)
  - a native test app with the Resource Owner Password grant, and a test user assigned to it with a password-only sign-on policy (test orgs only)
  - an access policy rule on the authorization server that allows the password and token exchange grants for both apps

  ```sh
  export OKTA_DOMAIN=<your-org>.okta.com          # no https://
  export OKTA_AUTH_SERVER_ID=<authorization server id>
  export OKTA_CLIENT_ID=<gateway app client id>
  export OKTA_CLIENT_SECRET=<gateway app client secret>
  export OKTA_TEST_CLIENT_ID=<test app client id>
  export OKTA_USERNAME=<test user>
  export OKTA_PASSWORD=<test user password>
  # optional: OKTA_AUDIENCE (default api://agentgateway-backend), OKTA_SCOPE (default backend.read)
  ```

## Part A: Okta

_Unverified: needs an Okta org._

1. Get the test user's access token from the custom authorization server. The password grant stands in for the app's sign-in.

   ```sh
   UT=$(curl -s https://$OKTA_DOMAIN/oauth2/$OKTA_AUTH_SERVER_ID/v1/token \
     -d grant_type=password -d client_id=$OKTA_TEST_CLIENT_ID \
     --data-urlencode username=$OKTA_USERNAME --data-urlencode password=$OKTA_PASSWORD \
     -d scope=openid | jq -r .access_token)
   echo "$UT" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq '{iss, aud, cid, scp}'
   ```

   Expected: `aud` is `api://agentgateway-backend`, `cid` is the test app and `scp` is `["openid"]`.

2. Create the base: kind cluster `agw-authn`, Solo Enterprise for agentgateway v2026.12.0 and the shared Gateway `agw`. This flow needs no Keycloak.

   ```sh
   ../../common/setup-base.sh
   ```

   Expected: the last line is `BASE-READY`.

3. In a second terminal, open the Gateway port-forward on `localhost:8888`.

   ```sh
   ../../common/port-forward.sh
   ```

   Expected: `Port-forwards running.`

4. Deploy the echo backend and store the gateway app's client secret. The preset reads the `clientSecret` key.

   ```sh
   kubectl create namespace flow-16
   kubectl -n flow-16 apply -f ../../common/manifests/echo.yaml
   kubectl -n flow-16 create secret generic okta-client --from-literal=clientSecret="$OKTA_CLIENT_SECRET"
   ```

   Expected: `secret/okta-client created`.

5. Apply the Okta backend, the route `/flow-16`, the JWT policy and the exchange. `render.sh` fills in your org.

   ```sh
   ./render.sh | kubectl apply -f -
   kubectl -n flow-16 get enterpriseagentgatewaypolicy
   ```

   Expected: `ACCEPTED True` for `flow-16-jwt` and `flow-16-okta`.

   The exchange, in short:

   ```yaml
   backend:
     entTokenExchange:
       okta:
         authServerId: <authorization server id>   # the preset calls /oauth2/<id>/v1/token
         audience: api://agentgateway-backend      # audience or scopes required
         scopes: [ backend.read ]
         clientAuth:
           clientId: <gateway app client id>
           secretRef: { name: okta-client }        # key clientSecret
           authMethod: ClientSecretBasic
         backendRef: { group: enterpriseagentgateway.solo.io, kind: EnterpriseAgentgatewayBackend, name: okta }
   ```

6. Call without a token.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-16/headers
   ```

   Expected: `401`.

7. Call with the user's token.

   ```sh
   curl -s -H "Authorization: Bearer $UT" http://localhost:8888/flow-16/headers \
     | jq '.authorization_claims | {aud, sub, scp, act}'
   ```

   Expected: HTTP 200. `sub` is still the test user, `scp` now has `backend.read`, and `act` names the gateway's app. The backend got a new token, not `$UT`.

## Part B: Google Cloud (README only)

_Unverified: needs a Google Cloud project with a workload identity pool. `setup.sh` does not run this part._

- Create a workload identity pool and an OIDC provider in it for the IdP that issues the user's token. Grant the federated principal the IAM roles it needs.
- The Google STS does not authenticate the caller of the exchange, so there is no client secret.
- Point an `EnterpriseAgentgatewayBackend` at `sts.googleapis.com:443` (with `policies.tls.sni: sts.googleapis.com`) and target the backend service with:

  ```yaml
  backend:
    entTokenExchange:
      google:
        audience: //iam.googleapis.com/projects/<project number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>
        scopes: [ https://www.googleapis.com/auth/cloud-platform ]
        backendRef: { group: enterpriseagentgateway.solo.io, kind: EnterpriseAgentgatewayBackend, name: google-sts }
        # subjectTokenType defaults to Jwt
  ```

- Expected: the backend receives an opaque Google access token, not the user's JWT. Google STS returns Google-scoped tokens only.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`. Without the Okta variables it prints `SKIP:` and exits with code 78 before it creates anything.

## Cleanup

```sh
./render.sh | kubectl delete -f -
kubectl delete namespace flow-16
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Okta](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/okta/)
- [Google Cloud](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/google/)
- [Identity providers](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/)
