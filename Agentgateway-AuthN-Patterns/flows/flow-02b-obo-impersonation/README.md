# Flow 02b: STS token exchange: impersonation

**Outbound.** The gateway swaps the user's IdP token for a short-lived token signed by the Solo STS.

## When to use

- Backends you own should trust one issuer (the STS) instead of every IdP.
- The backend needs the user's identity but never the raw IdP token.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant STS as Solo STS (controller :7777)
    participant B as Backend
    C->>GW: Request + Bearer user JWT
    GW->>GW: jwtAuthentication (preserveToken: true)
    GW->>STS: RFC 8693 exchange (subject = user JWT)
    STS->>STS: Validate subject (JWKS), narrow scope, cap lifetime
    STS-->>GW: STS-signed JWT (sub = user, no act)
    GW->>B: Request + Bearer STS JWT
    B->>STS: Fetch /.well-known/jwks.json (cached)
    B-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-02b-obo-impersonation.mmd`](../../diagrams/flow-02b-obo-impersonation.mmd)

## Config sketch

Source: Lab: `workshops/agentic-platform-demo/gateway/23-obo.yaml`.

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: mcp-obo, namespace: agentgateway-system }
spec:
  targetRefs: [ { group: enterpriseagentgateway.solo.io, kind: EnterpriseAgentgatewayBackend, name: governed-mcp } ]
  backend:
    tokenExchange:
      mode: ExchangeOnly           # needs jwtAuthentication with preserveToken: true on the route
```

## Gotchas

- Enable the STS with the `tokenExchange` Helm values; use the plural validator settings (the singular `subjectValidator`, `actorValidator`, `apiValidator` are deprecated).
- No `act` claim: the backend cannot tell which agent called. Use [Flow 02a](../flow-02a-obo-delegation/) for that.
- Since 2026.11.0 a requested scope must be held by the subject token, and the issued token never outlives the subject token.

## Docs

- [About Solo STS token exchange](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/about/)
- [Impersonation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/impersonation/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- [G4 Token flow: on-behalf-of](../../../workshops/agentic-platform-demo/modules/G4-token-flow-obo.md)
- G8 Two credentials on one MCP route (on a branch, not yet in the modules index)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
