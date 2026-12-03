# Flow 07: Claim-based credential mapping

**Outbound.** A CEL transformation picks the upstream credential from the caller's claims.

## When to use

- Different teams or tiers must reach the backend with different credentials, and the backend has no notion of your users.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant B as Backend
    C->>GW: Request + Bearer JWT
    GW->>GW: jwtAuthentication validates
    GW->>GW: transformation: Authorization = f(jwt.team)
    GW->>B: Request + mapped credential
    B-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-07-claim-based-mapping.mmd`](../../diagrams/flow-07-claim-based-mapping.mmd)

## Config sketch

Source: Field shape from the lab (`traffic.transformation.request.set`, G8 branch); values illustrative.

```yaml
  traffic:
    transformation:
      request:
        set:
          - name: authorization
            value: 'jwt.team == "engineering" ? "Bearer " + "eng-token" : "Bearer " + "default-token"'
```

## Gotchas

- The CEL value is the whole header, so include `Bearer ` yourself.
- Literal tokens in CEL end up in the policy object. For real credentials, prefer a static key per backend and route by claim. Reading Secret values from CEL: _Unverified_.

## Docs

- [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/key/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
