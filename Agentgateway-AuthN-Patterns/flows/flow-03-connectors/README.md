# Flow 03: Connectors (per-user SaaS credentials)

**Outbound.** Each user connects their own SaaS account per MCP target; the identity service stores it and the gateway injects it.

## When to use

- Agents call SaaS MCP servers (code hosting, ticketing) with each user's own account.
- Users connect ahead of time on the Connectors page, or on demand from a link the gateway returns.
- Replaces interactive elicitation, which is deprecated.

## Sequence

```mermaid
sequenceDiagram
    participant U as User
    participant MC as MCP client or agent
    participant GW as agentgateway
    participant IS as Identity service
    participant SaaS as SaaS OAuth + MCP server
    U->>IS: Connect target on the Connectors page (OAuth with SaaS)
    IS->>IS: Store encrypted grant (PostgreSQL, KEK)
    MC->>GW: tools/call + Bearer user JWT
    GW->>IS: Exchange user JWT for the target's credential
    alt connected
        IS-->>GW: User's SaaS token
        GW->>SaaS: tools/call + SaaS token
        SaaS-->>MC: Result (via gateway)
    else not connected
        GW-->>MC: URL-mode elicitation with the grant link
    end
```

Diagram source: [`diagrams/flow-03-connectors.mmd`](../../diagrams/flow-03-connectors.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
  backend:
    entConnector:
      displayName: Code hosting
      oauth:
        authorizeUrl: https://saas.example.com/login/oauth/authorize
        tokenEndpoint: { url: https://saas.example.com/login/oauth/access_token }
        client:
          static:
            clientId: ${CLIENT_ID}
            auth: { method: client_secret_post, clientSecretRef: { name: saas-oauth } }
        scopes: [ repo ]
```

## Gotchas

- Needs the identity service (Helm `identity` values) and an `EnterpriseIdentityConfig` named `default` whose `trust.issuers` lists the user's token issuer.
- One grant per MCP target: five targets means five connections per user. Renaming a backend or target invalidates grants.
- Only one auth field per level: a connector cannot be combined with `auth`, `tokenExchange`, `entTokenExchange` or `workloadIdentity` there.

## Docs

- [About connectors](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/connectors/about/)
- [Configure connectors](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/connectors/configure/)
- [About the identity service](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/install/identity-service/about/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- [G2 Down-scoped SaaS tools (front door only)](../../../workshops/agentic-platform-demo/modules/G2-mcp-down-scoped-saas.md)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
