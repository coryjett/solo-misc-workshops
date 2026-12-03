# Flow 12: Two credentials on one route

**Inbound.** The user and the workload each present a credential in their own header; both must pass.

## When to use

- A backend must know the user and the approved workload acting for them; either one alone is refused.

## Sequence

```mermaid
sequenceDiagram
    participant W as Workload (for a user)
    participant GW as agentgateway
    participant EA as Solo ext auth service
    participant IdP as Identity provider
    participant M as MCP server
    W->>GW: Request + x-workload-token (JWT) + Authorization: Bearer (user)
    GW->>GW: jwtAuthentication on x-workload-token (strips it)
    GW->>EA: entExtAuth check
    EA->>IdP: Introspect user token
    IdP-->>EA: active, user, groups
    EA-->>GW: Allow + user metadata (extauthz.*)
    GW->>GW: authorization on extauthz.* claims
    GW->>M: Request (user identity in a header or exchanged token)
    M-->>W: Result (via gateway)
```

Diagram source: [`diagrams/flow-12-multi-header-auth.mmd`](../../diagrams/flow-12-multi-header-auth.mmd)

## Config sketch

Source: Lab: `workshops/agentic-platform-demo/gateway/54-dual-credential.yaml` (G8 branch), trimmed.

```yaml
  traffic:
    jwtAuthentication:             # credential 1: the workload
      mode: Strict
      location:
        header: { name: x-workload-token }
      providers:
        - issuer: https://workload-idp.lab.internal
          audiences: [ g8-dual-mcp ]
          jwks: { inline: '${G8_JWKS}' }
---
  traffic:
    entExtAuth:                    # credential 2: the user, introspected (Flow 21)
      authConfigRef: { name: g8-user-introspection, namespace: agentgateway-system }
```

## Gotchas

- Use different policy fields for the two checks (here `jwtAuthentication` and `entExtAuth`), so neither replaces the other on merge.
- Two `jwtAuthentication` policies on one route, each with its own header: _Unverified_ on v2026.12.0; policies that set the same field may merge rather than both apply.
- A 401 or 403 does not say which credential failed; use the gateway logs.

## Docs

- [About JWT authentication](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/about/)
- [Access token validation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/access-token/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- G8 Two credentials on one MCP route (on a branch, not yet in the modules index)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
