# Flow 22 example: Cross App Access (ID-JAG)

**Shows:** the gateway calls another organization's API as the signed-in user, with no second sign-in. It trades the user's OIDC ID token for an ID-JAG at the user's IdP, then trades the ID-JAG for an access token at the resource's authorization server.

- Leg 1: RFC 8693 token exchange at the IdP, which returns an ID-JAG bound to the resource authorization server (RAS)
- Leg 2: RFC 7523 jwt-bearer grant at the RAS, which returns the access token for the API
- Gateway check: the ID token's signature, issuer and audience, before any exchange
- Backend: `echo`, which reports the token it received
- Tested in CI: only when the `XAA_*` secrets are set; otherwise SKIP.

_Unverified: needs an IdP and a resource authorization server that support the Identity Assertion Authorization Grant (ID-JAG). Stock Keycloak does not issue ID-JAGs; the docs demo uses a Keycloak build with the experimental `identity-assertion-jwt` feature. The steps follow the API reference and the Cross App Access docs; CI has not run them without such a setup._

## Prerequisites

- Docker, [kind](https://kind.sigs.k8s.io/), kubectl, helm, curl, jq, python3
- A Solo Enterprise for agentgateway license: `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder. kind switches your kubectl context to `kind-agw-authn`.
- At the IdP: a confidential client for the gateway that may request ID-JAGs for the RAS, and a test user.
- At the RAS: a confidential client for the gateway that accepts ID-JAGs from the IdP (jwt-bearer grant).

  ```sh
  # The IdP and the gateway's client there
  export XAA_ISSUER=https://idp.example.com                    # iss of the user's ID token
  export XAA_JWKS_URL=https://idp.example.com/oauth2/keys
  export XAA_IDP_TOKEN_URL=https://idp.example.com/oauth2/token
  export XAA_CLIENT_ID=<gateway client at the IdP>              # also the aud of the ID token
  export XAA_CLIENT_SECRET=<its secret>
  # The resource authorization server and the gateway's client there
  export XAA_RAS_TOKEN_URL=https://auth.partner.example.com/oauth2/token
  export XAA_RAS_CLIENT_ID=<gateway client at the RAS>
  export XAA_RAS_CLIENT_SECRET=<its secret>
  export XAA_AUDIENCE=https://auth.partner.example.com          # the RAS identifier; the ID-JAG is bound to it
  # The user's ID token: paste one, or let setup.sh use the password grant at the IdP (test setups only)
  # export XAA_ID_TOKEN=<id token>
  export XAA_USERNAME=<test user>
  export XAA_PASSWORD=<test user password>
  # optional: XAA_SCOPES="todos.read" (space separated), XAA_NO_ACCESS_TOKEN_SCOPE=1 (no scope on leg 2)
  ```

## Steps

_Unverified: needs an IdP and a RAS with Cross App Access._

1. Get the user's OIDC ID token from the IdP. The password grant stands in for the app's sign-in.

   ```sh
   IDT=$(curl -s -u "$XAA_CLIENT_ID:$XAA_CLIENT_SECRET" "$XAA_IDP_TOKEN_URL" \
     -d grant_type=password --data-urlencode username=$XAA_USERNAME --data-urlencode password=$XAA_PASSWORD \
     -d scope=openid | jq -r .id_token)
   echo "$IDT" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq '{iss, aud, sub}'
   ```

   Expected: `iss` is `$XAA_ISSUER` and `aud` is `$XAA_CLIENT_ID`.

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

4. Deploy the echo backend and store the gateway's two client secrets, one per leg.

   ```sh
   kubectl create namespace flow-22
   kubectl -n flow-22 apply -f ../../common/manifests/echo.yaml
   kubectl -n flow-22 create secret generic xaa-idp-client --from-literal=clientSecret="$XAA_CLIENT_SECRET"
   kubectl -n flow-22 create secret generic xaa-ras-client --from-literal=clientSecret="$XAA_RAS_CLIENT_SECRET"
   ```

   Expected: `secret/xaa-idp-client created` and `secret/xaa-ras-client created`.

5. Apply the route `/flow-22`, the JWT policy and the Cross App Access policy. `render.sh` fills in your endpoints.

   ```sh
   ./render.sh | kubectl apply -f -
   kubectl -n flow-22 get enterpriseagentgatewaypolicy
   ```

   Expected: `ACCEPTED True` for `flow-22-jwt` and `flow-22-xaa`.

   The exchange, in short:

   ```yaml
   backend:
     auth:
       crossAppAccess:
         identityProvider:
           url: https://idp.example.com/oauth2/token
           clientAuth: { clientId: <gateway at IdP>, method: ClientSecretBasic, secretRef: { name: xaa-idp-client, key: clientSecret } }
         resourceAuthorizationServer:
           url: https://auth.partner.example.com/oauth2/token
           clientAuth: { clientId: <gateway at RAS>, method: ClientSecretBasic, secretRef: { name: xaa-ras-client, key: clientSecret } }
         audience: https://auth.partner.example.com
         subjectToken:
           source: { expression: jwt.rawToken.unredacted() }   # the JWT policy strips Authorization
   ```

6. Call without a token, and with a token that is not a JWT.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8888/flow-22/todos
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer not.a.jwt" http://localhost:8888/flow-22/todos
   ```

   Expected: `401` twice. No exchange happens.

7. Call with the user's ID token.

   ```sh
   R=$(curl -s -H "Authorization: Bearer $IDT" http://localhost:8888/flow-22/todos)
   [ "$(echo "$R" | jq -r .headers.authorization)" = "Bearer $IDT" ] && echo "got the ID token" || echo "got another token"
   echo "$R" | jq '.authorization_claims | {iss, aud, sub, azp, scope}'
   ```

   Expected: HTTP 200, `got another token`, and, when the RAS issues JWTs, claims from the RAS for the same user (`null` for an opaque token).

## Variants (not run by setup.sh)

- **SAML subjects.** `backend.entCrossAppAccess` with `subjectToken.tokenType: Saml2` and `bootstrapScopes` accepts a base64 SAML 2.0 assertion.
- **Private key JWT.** Set `clientAuth.method: PrivateKeyJwt` with `privateKeyJwt.signingKeyRef`, which many enterprise IdPs require.
- **Leg 2 scope.** Some authorization servers reject `scope` on the jwt-bearer leg. Set `accessTokenScopes: []` (`XAA_NO_ACCESS_TOKEN_SCOPE=1`).

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`. Without the `XAA_*` variables it prints `SKIP:` and exits with code 78 before it creates anything.

## Cleanup

```sh
./render.sh | kubectl delete -f -
kubectl delete namespace flow-22
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Cross App Access](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/cross-app-access/)
