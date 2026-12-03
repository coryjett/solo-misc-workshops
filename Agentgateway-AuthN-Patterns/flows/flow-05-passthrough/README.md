# Flow 05: Passthrough

**Outbound.** The backend receives the caller's own JWT, re-added after the gateway validated it.

## When to use

- The backend validates the same token itself and trusts the same IdP.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant B as Backend
    C->>GW: Request + Bearer JWT
    GW->>GW: jwtAuthentication validates and strips
    GW->>B: Request + Bearer JWT (backend.auth.passthrough)
    B->>B: Validate the same token
    B-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-05-passthrough.mmd`](../../diagrams/flow-05-passthrough.mmd)

## Config sketch

Source: Docs (Static keys and passthrough), not the lab.

```yaml
  backend:
    auth:
      passthrough: {}
      # location: { header: { name: x-forwarded-token } }   # optional: write it somewhere else
```

## Gotchas

- Forwards only a JWT that `jwtAuthentication` validated on the route. API keys and basic credentials stay stripped.
- Prefer passthrough over `preserveToken: true`: the token is re-added only on the request to the backend.
- With ext auth alone, the Authorization header is not stripped, so it reaches the backend without passthrough.

## Docs

- [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/key/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
