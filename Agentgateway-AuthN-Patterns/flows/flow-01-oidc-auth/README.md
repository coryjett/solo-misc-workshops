# Flow 01: JWT authentication (OIDC token validation)

**Inbound.** The caller already holds a token from your IdP; the gateway validates it against the IdP's JWKS.

## When to use

- Users or agents that already signed in somewhere else (a portal, a CLI, an agent runtime) and send `Authorization: Bearer`.
- Policy keys on claims: user, groups, client.
- The gateway does not run the login itself. For a gateway-driven browser login, see [Flow 20](../flow-20-oidc-browser-login/).

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant IdP as Identity provider
    participant GW as agentgateway
    participant B as Backend
    C->>IdP: Sign in (any OIDC flow)
    IdP-->>C: Access token (JWT)
    C->>GW: Request + Authorization: Bearer JWT
    GW->>IdP: Fetch JWKS (cached)
    GW->>GW: Check signature, iss, aud, exp
    alt valid
        GW->>B: Request (token removed unless preserveToken)
        B-->>GW: Response
        GW-->>C: Response
    else invalid or missing
        GW-->>C: 401
    end
```

Diagram source: [`diagrams/flow-01-oidc-auth.mmd`](../../diagrams/flow-01-oidc-auth.mmd)

## Config sketch

Source: Lab: `workshops/agentic-platform-demo/gateway/20-identity.yaml`.

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: mcp-jwt, namespace: agentgateway-system }
spec:
  targetRefs: [ { group: gateway.networking.k8s.io, kind: HTTPRoute, name: governed-mcp } ]
  traffic:
    jwtAuthentication:
      mode: Strict                 # or Optional, Permissive
      preserveToken: true          # keep the token if an outbound exchange needs it
      providers:
        - issuer: ${OIDC_ISSUER}
          audiences: [ agentgateway ]
          jwks:
            remote:
              backendRef: { name: keycloak, namespace: keycloak, port: 8080 }
              jwksPath: /realms/${KC_REALM}/protocol/openid-connect/certs
```

## Gotchas

- `providers[].jwks` is `remote` (backendRef or url, plus jwksPath) or `inline`.
- `location` reads the token from another header, a query parameter or a cookie. Default is `Authorization: Bearer`.
- The gateway removes the validated token by default. Set `preserveToken: true` only when a later step needs it; for plain forwarding prefer `backend.auth.passthrough` ([Flow 05](../flow-05-passthrough/)).
- `validation.requiredClaims` adds presence checks (`exp`, `nbf`, `aud`, `sub`). `exp` is required by default.

## Docs

- [About JWT authentication](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/about/)
- [Set up JWT authentication](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/setup/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- [L2 Model access by identity](../../../workshops/agentic-platform-demo/modules/L2-llm-access-by-identity.md)
- [K2 Same agent, different user](../../../workshops/agentic-platform-demo/modules/K2-kagent-same-agent-different-user.md)
- [A1 A2A: who can call whom](../../../workshops/agentic-platform-demo/modules/A1-a2a-who-calls-whom.md)
- L8 Coding tools through the gateway (on a branch, not yet in the modules index)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
