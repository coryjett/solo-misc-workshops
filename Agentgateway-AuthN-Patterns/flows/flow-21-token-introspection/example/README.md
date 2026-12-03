# Flow 21 example: token introspection

**Shows:** the gateway asks the IdP on every request whether a token is still active (RFC 7662), so a revoked token fails at once.

- Signature checks alone accept a revoked token until it expires; introspection does not
- `extauth.solo.io/v1 AuthConfig` with `oauth2.accessTokenValidation.introspection`, used by `traffic.entExtAuth`
- The gateway's ext-auth service calls Keycloak's introspection endpoint as client `agw-introspector`
- Keycloak answers `active: true` only when the introspecting client is in the token's audience; the demo realm adds `agw-introspector` to the `aud` of `agw-client` tokens (without it, every token reads as inactive)
- Works the same for opaque (non-JWT) tokens
- Tested in CI: yes

## Prerequisites

- Docker, kind, kubectl, helm, curl, jq, python3
- `export AGENTGATEWAY_LICENSE_KEY=<key>`
- Run the commands from this folder

## Steps

1. Create the base (cluster, agentgateway, Keycloak). The chart deploys the ext-auth service for the GatewayClass.

   ```sh
   ../../common/setup-base.sh --keycloak
   ```

   Expected: `BASE-READY`.

2. In a second terminal, open the port-forwards.

   ```sh
   ../../common/port-forward.sh
   ```

3. Deploy the echo backend, the AuthConfig, the route and the policy.

   ```sh
   kubectl create namespace flow-21
   kubectl -n flow-21 apply -f ../../common/manifests/echo.yaml
   kubectl apply -f flow.yaml
   kubectl -n flow-21 get enterpriseagentgatewaypolicy flow-21-introspection
   ```

   Expected: `ACCEPTED True`.

   The introspection, in short:

   ```yaml
   oauth2:
     accessTokenValidation:
       introspection:
         introspectionUrl: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/protocol/openid-connect/token/introspect
         clientId: agw-introspector
         clientSecretRef: { name: introspector-client, namespace: flow-21 }
       cacheTimeout: 0s
   ```

4. Sign in as alice and call.

   ```sh
   T=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice | jq -r .access_token)
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $T" http://localhost:8888/flow-21/data
   ```

   Expected: `200`.

5. Revoke the token (as the user signing out would), then call again.

   ```sh
   curl -s -u agw-client:agw-client-secret http://localhost:8080/realms/agw/protocol/openid-connect/revoke \
     --data-urlencode "token=$T" -d token_type_hint=access_token
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $T" http://localhost:8888/flow-21/data
   ```

   Expected: `403`. The token's signature and `exp` are still valid; only introspection knows it was revoked.

6. Call with a token Keycloak never issued.

   Expected: `403`.

## Run it all

```sh
./setup.sh
```

Expected: `RESULT: PASS`.

## Cleanup

```sh
kubectl delete -f flow.yaml
kubectl delete namespace flow-21
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Access token validation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/access-token/)
- [OAuth with ext auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/about/)
