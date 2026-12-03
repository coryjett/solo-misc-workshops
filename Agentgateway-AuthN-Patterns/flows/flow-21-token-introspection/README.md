# Flow 21: Token introspection

**Inbound.** The ext auth service asks the IdP whether each token is still active, so opaque and revoked tokens are handled.

## When to use

- The IdP issues opaque tokens.
- A revoked or signed-out token must stop working at once, not at expiry.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant EA as Solo ext auth service
    participant IdP as Identity provider
    participant B as Backend
    C->>GW: Request + Bearer token
    GW->>EA: entExtAuth check
    EA->>IdP: POST introspect (client credentials)
    IdP-->>EA: active, sub, scope, groups
    alt active
        EA-->>GW: Allow + metadata (extauthz.*)
        GW->>B: Request
        B-->>C: Response (via gateway)
    else inactive
        EA-->>GW: Deny
        GW-->>C: 403
    end
```

Diagram source: [`diagrams/flow-21-token-introspection.mmd`](../../diagrams/flow-21-token-introspection.mmd)

## Config sketch

Source: Lab: `workshops/agentic-platform-demo/gateway/54-dual-credential.yaml` (G8 branch), trimmed.

```yaml
apiVersion: extauth.solo.io/v1
kind: AuthConfig
metadata: { name: g8-user-introspection, namespace: agentgateway-system }
spec:
  configs:
    - oauth2:
        accessTokenValidation:
          introspection:
            introspectionUrl: http://keycloak.keycloak.svc.cluster.local:8080/realms/${KC_REALM}/protocol/openid-connect/token/introspect
            clientId: g8-introspect
            clientSecretRef: { name: g8-introspect-secret, namespace: agentgateway-system }
---
  traffic:
    entExtAuth:
      authConfigRef: { name: g8-user-introspection, namespace: agentgateway-system }
```

## Gotchas

- Every request calls the IdP unless you cache; caching delays revocation.
- Introspection gives the gateway claims, not a JWT. A truly opaque token cannot be passed to the STS or an IdP exchange; a JWT access token can (G8 does this with Keycloak).
- Introspection settings are in the Solo ext auth API reference; the agentgateway docs page shows JWT validation.

## Docs

- [Access token validation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/access-token/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- G8 Two credentials on one MCP route (on a branch, not yet in the modules index)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
