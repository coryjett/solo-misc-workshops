# Flow 17 example: Microsoft Entra ID on-behalf-of (OBO)

**Shows:** the gateway validates the user's Entra token, then exchanges it in the proxy with the Entra OBO grant for a token to the downstream API (Microsoft Graph). The backend gets a Graph token for the same user, never the original token.

- IdP: your Microsoft Entra ID tenant (public cloud only)
- Gateway check: a v2 Entra access token whose `aud` is the middle-tier app
- Exchange: `entTokenExchange.entra`, which runs in the proxy (the older `tokenExchange.entra` through the STS is deprecated)
- Backend: `echo`, which reports the token it received
- Tested in CI: only when the Entra secrets are set; otherwise SKIP.

_Unverified: needs a Microsoft Entra ID tenant. The steps follow the API reference and the Entra OBO docs; CI has not run them without a tenant._

## Prerequisites

- Docker, [kind](https://kind.sigs.k8s.io/), kubectl, helm, curl, jq, python3
- A Solo Enterprise for agentgateway license: `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder. kind switches your kubectl context to `kind-agw-authn`.
- An Entra app registration for the middle tier (the gateway acts as this app):
  - a client secret (or a certificate, see the variant below)
  - **Expose an API**: Application ID URI `api://<client id>` and a delegated scope `access_as_user`
  - **Manifest**: `"requestedAccessTokenVersion": 2`, so user tokens carry issuer `https://login.microsoftonline.com/<tenant>/v2.0` and `aud` equal to the client ID
  - **API permissions**: Microsoft Graph delegated `User.Read`, with admin or user consent
  - for the scripted password grant only: a test user without MFA (the password grant cannot do MFA)

  ```sh
  export ENTRA_TENANT_ID=<tenant GUID>       # a GUID, not a domain and not "common"
  export ENTRA_CLIENT_ID=<middle-tier app client GUID>
  export ENTRA_CLIENT_SECRET=<client secret>
  # A user token: either paste one ...
  # export ENTRA_USER_TOKEN=<access token for api://$ENTRA_CLIENT_ID/access_as_user>
  # ... or let setup.sh get one with the password grant (test tenants only)
  export ENTRA_USERNAME=<test user UPN>
  export ENTRA_PASSWORD=<test user password>
  # optional: ENTRA_OBO_SCOPE (default https://graph.microsoft.com/User.Read)
  ```

## Steps

_Unverified: needs an Entra ID tenant._

1. Get the user's access token for the middle-tier app. The password grant stands in for the app's interactive sign-in.

   ```sh
   UT=$(curl -s https://login.microsoftonline.com/$ENTRA_TENANT_ID/oauth2/v2.0/token \
     -d grant_type=password -d client_id=$ENTRA_CLIENT_ID --data-urlencode client_secret=$ENTRA_CLIENT_SECRET \
     --data-urlencode username=$ENTRA_USERNAME --data-urlencode password=$ENTRA_PASSWORD \
     --data-urlencode "scope=api://$ENTRA_CLIENT_ID/access_as_user" | jq -r .access_token)
   echo "$UT" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq '{iss, aud, ver, scp}'
   ```

   Expected: `ver` is `2.0`, `aud` is your client ID and `scp` is `access_as_user`.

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

4. Deploy the echo backend and store the client secret.

   ```sh
   kubectl create namespace flow-17
   kubectl -n flow-17 apply -f ../../common/manifests/echo.yaml
   kubectl -n flow-17 create secret generic entra-obo-client-secret --from-literal=client_secret="$ENTRA_CLIENT_SECRET"
   ```

   Expected: `secret/entra-obo-client-secret created`.

5. Apply the Entra login backend, the route `/flow-17`, the JWT policy and the OBO exchange. `render.sh` fills in your tenant and client ID.

   ```sh
   ./render.sh | kubectl apply -f -
   kubectl -n flow-17 get enterpriseagentgatewaypolicy
   ```

   Expected: `ACCEPTED True` for `flow-17-jwt` and `flow-17-obo`.

   The exchange, in short:

   ```yaml
   backend:
     entTokenExchange:
       entra:
         tenantId: "<tenant GUID>"
         scopes: [ "https://graph.microsoft.com/User.Read" ]
         clientAuth:
           clientId: "<middle-tier client GUID>"     # must equal the aud of the user token
           clientSecretRef: { name: entra-obo-client-secret, key: client_secret }
         backendRef: { group: agentgateway.dev, kind: AgentgatewayBackend, name: entra-login }
   ```

6. Call without a token.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-17/me
   ```

   Expected: `401`.

7. Call with the user's token.

   ```sh
   curl -s -H "Authorization: Bearer $UT" http://localhost:8888/flow-17/me \
     | jq '.authorization_claims | {aud, scp, oid}'
   ```

   Expected: HTTP 200. `aud` is Microsoft Graph (`https://graph.microsoft.com` or its app ID `00000003-0000-0000-c000-000000000000`), `scp` includes `User.Read`, and `oid` is the same user as in step 1.

## Variants (not run by setup.sh)

- **Certificate instead of secret.** Upload the certificate to the app registration, create `kubectl -n flow-17 create secret tls entra-obo-cert --cert=<crt> --key=<key>`, and replace `clientSecretRef` with `certificateKeyPairRef: { name: entra-obo-cert }`.
- **Your own downstream API.** Set `ENTRA_OBO_SCOPE=api://<downstream app id>/<scope>` before `render.sh`, and grant the middle-tier app that delegated permission.

## Troubleshooting

- `invalid_grant` from Entra: the user token's `aud` does not match `clientAuth.clientId`, or consent for the downstream scope is missing.
- `401` with a valid token: the token is v1 (`ver: 1.0`, issuer `https://sts.windows.net/...`). Set `requestedAccessTokenVersion` to 2 in the app manifest and get a new token.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`. Without the Entra variables it prints `SKIP:` and exits with code 78 before it creates anything.

## Cleanup

```sh
./render.sh | kubectl delete -f -
kubectl delete namespace flow-17
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Microsoft Entra ID](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/entra/)
- [Identity providers](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/)
