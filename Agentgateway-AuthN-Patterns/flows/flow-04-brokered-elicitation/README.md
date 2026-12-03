# Flow 04: Brokered elicitation: agent flow

**Outbound.** An agent that already holds an IdP token gets the upstream consent link on its first call; after one approval the STS supplies the user's SaaS token.

## When to use

- Local or headless agents that get their own IdP token and do not act as MCP OAuth clients.
- Same configuration as [Flow 04b](../flow-04b-brokered-eager-consent/); no setting selects it.

## Sequence

```mermaid
sequenceDiagram
    participant A as Agent (has IdP token)
    participant GW as agentgateway
    participant STS as Solo STS (OAuth issuer)
    participant U as User's browser
    participant Up as Upstream OAuth provider
    participant M as MCP server
    A->>GW: MCP request + Bearer IdP token
    GW->>STS: Elicitation token exchange
    STS-->>GW: No stored token: upstream authorize URL
    GW-->>A: 400 with the URL
    A->>U: Show the URL
    U->>Up: Approve
    Up-->>STS: Code, then token (stored encrypted)
    A->>GW: Retry MCP request
    GW->>STS: Exchange
    STS-->>GW: User's upstream token
    GW->>M: Request + upstream token
    M-->>A: Result (via gateway)
```

Diagram source: [`diagrams/flow-04-brokered-elicitation.mmd`](../../diagrams/flow-04-brokered-elicitation.mmd)

## Config sketch

Source: Docs (Brokered elicitation), not the lab.

```yaml
  backend:
    entElicitation:
      brokered:
        mcpResourcePath: /mcp/saas
        chainedAuth:
          oauth:
            baseUrl: https://saas.example.com      # metadata discovery
            scopes: [ read ]
    entTokenExchange:
      solo:
        elicitation: {}
```

## Gotchas

- The 400 carrying the URL is specific to Solo Enterprise for agentgateway, not an MCP elicitation.
- Credentials are per MCP resource, not per target; for per-target grants use connectors ([Flow 03](../flow-03-connectors/)).

## Docs

- [About brokered elicitation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/about/)
- [Agent flow](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/agent/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
