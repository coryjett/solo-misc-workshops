# Flow 04b: Brokered elicitation: chained consent at connect time

**Outbound.** When an MCP client connects, the gateway's OAuth issuer runs the IdP login and the upstream consent in one browser session.

## When to use

- Every user needs their own credential for one upstream service, and a prompt in the middle of a session is not acceptable.
- Brokered elicitation is still supported; interactive elicitation is deprecated.

## Sequence

```mermaid
sequenceDiagram
    participant MC as MCP client
    participant GW as agentgateway
    participant ISS as OAuth issuer (Solo STS)
    participant IdP as Your IdP
    participant Up as Upstream OAuth provider
    participant M as MCP server
    MC->>GW: MCP request, no token
    GW-->>MC: 401 + metadata (issuer = gateway /oauth-issuer)
    MC->>ISS: Register + authorize
    ISS->>IdP: Downstream login (OIDC)
    IdP-->>ISS: ID token + access token
    ISS->>Up: Upstream authorization (consent screen optional)
    Up-->>ISS: User's upstream token (stored encrypted)
    ISS-->>MC: Code, then the IdP access token
    MC->>GW: MCP request + Bearer IdP token
    GW->>ISS: Elicitation exchange
    ISS-->>GW: User's upstream token
    GW->>M: Request + upstream token
    M-->>MC: Result (via gateway)
```

Diagram source: [`diagrams/flow-04b-brokered-eager-consent.mmd`](../../diagrams/flow-04b-brokered-eager-consent.mmd)

## Config sketch

Source: Docs (Consent screen), not the lab.

```yaml
  backend:
    entElicitation:
      brokered:
        mcpResourcePath: /mcp/saas
        chainedAuth:
          oauth:
            baseUrl: https://saas.example.com      # or authorizeUrl and accessTokenUrl
            scopes: [ read ]
            consent: { disabled: false }
    entTokenExchange:
      solo:
        elicitation: {}
```

## Gotchas

- The issuer is configured once at the controller (Helm `tokenExchange` plus issuer settings) and reached through a gateway route for `/oauth-issuer`.
- The issuer does not sign its own tokens; the MCP client gets your IdP's token.
- Downstream-only login (no upstream credential) uses the same issuer without `chainedAuth`.

## Docs

- [About brokered elicitation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/about/)
- [Set up brokered elicitation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/setup/)
- [Consent screen](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/consent-screen/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
