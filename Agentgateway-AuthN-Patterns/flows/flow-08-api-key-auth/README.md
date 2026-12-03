# Flow 08: API keys

**Inbound.** Apps and jobs send a key; the gateway matches it against keys stored in Secrets or ConfigMaps.

## When to use

- Apps, scripts and batch jobs that cannot run an OIDC login but still need an identity, limits and revocation.
- Key metadata (app, group) feeds authorization and budgets as `apiKey.*` in CEL.

## Sequence

```mermaid
sequenceDiagram
    participant C as App or job
    participant GW as agentgateway
    participant B as Backend
    C->>GW: Request + Authorization: Bearer <key>
    GW->>GW: Match key (Secret or ConfigMap), load metadata
    alt match
        GW->>B: Request (key stripped)
        B-->>GW: Response
        GW-->>C: Response
    else no match
        GW-->>C: 401
    end
```

Diagram source: [`diagrams/flow-08-api-key-auth.mmd`](../../diagrams/flow-08-api-key-auth.mmd)

## Config sketch

Source: Lab: `workshops/agentic-platform-demo/gateway/49-api-keys.yaml`.

```yaml
  traffic:
    apiKeyAuthentication:
      mode: Strict
      secretSelector: { matchLabels: { l7-demo: virtual-keys } }   # one Secret per key, with app and group metadata
```

## Gotchas

- Exactly one of `secretRef`, `secretSelector` or `configMapSelector`. ConfigMap keys must be stored as `keyHash` (`sha256:<hex>`).
- The key is stripped before the backend, and passthrough does not restore it.
- No user token comes out of this, so user-token exchanges do not apply. Pair with a static key outbound.

## Docs

- [API key authentication](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/apikey/)
- [API keys for LLMs](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/llm/api-keys/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- [L7 API keys and virtual keys](../../../workshops/agentic-platform-demo/modules/L7-llm-api-keys.md)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
