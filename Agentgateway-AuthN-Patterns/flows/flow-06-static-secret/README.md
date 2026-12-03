# Flow 06: Static key

**Outbound.** The gateway adds one shared credential from a Secret; callers never see it.

## When to use

- An LLM provider key or service key that every caller shares and that must never reach laptops.
- Need more than one header (a key plus a token)? Use `credentials[]`, up to 8 entries each with its own location.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant B as Provider or API
    C->>GW: Request (caller's own credential)
    GW->>GW: Authenticate caller, apply policy and budgets
    GW->>B: Request + Authorization: Bearer <key from Secret>
    B-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-06-static-secret.mmd`](../../diagrams/flow-06-static-secret.mmd)

## Config sketch

Source: Lab: `workshops/agentic-platform-demo/gateway/40-models.yaml` (first block); API reference (second block).

```yaml
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayModel
spec:
  provider: OpenAI
  policies:
    auth: { secretRef: { name: openai-key } }   # the key lives in the gateway, not on laptops
---
  backend:
    auth:
      secretRef: { name: api-key }              # primary credential
      credentials:                               # extra headers, each from a Secret (or gcp)
        - location: { header: { name: x-tenant-key } }
          secretRef: { name: tenant-key, key: value }
```

## Gotchas

- The default Secret key is `Authorization`; a `Bearer ` prefix is stripped only from that key. Store the bare token.
- `location` applies to `key`, `secretRef` and `passthrough`; `credentials[]` entries carry their own.
- For a per-group credential chosen from claims, see [Flow 07](../flow-07-claim-based-mapping/).

## Docs

- [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/key/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- [L7 API keys and virtual keys](../../../workshops/agentic-platform-demo/modules/L7-llm-api-keys.md)
- L8 Coding tools through the gateway (on a branch, not yet in the modules index)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
