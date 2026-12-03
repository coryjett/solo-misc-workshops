# Flow 11b: MCP OAuth sign-in with a pre-registered client

**Inbound.** Same as Flow 11, but the gateway answers registration with a fixed client ID instead of proxying it to the IdP.

## When to use

- The IdP does not allow dynamic client registration, or security wants one known public client.

## Sequence

```mermaid
sequenceDiagram
    participant MC as MCP client
    participant GW as agentgateway
    participant IdP as Identity provider
    participant M as MCP server
    MC->>GW: MCP request, no token
    GW-->>MC: 401 + resource metadata
    MC->>GW: Dynamic client registration
    GW-->>MC: Fixed client_id (mcp.clientId), no call to the IdP
    MC->>IdP: Authorization code + PKCE (user signs in)
    IdP-->>MC: Access token (JWT)
    MC->>GW: MCP request + Bearer JWT
    GW->>GW: Validate
    GW->>M: MCP request
    M-->>MC: Result (via gateway)
```

Diagram source: [`diagrams/flow-11b-mcp-oauth-clientid.mmd`](../../diagrams/flow-11b-mcp-oauth-clientid.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
      mcp:
        provider: Entra
        clientId: ${MCP_CLIENT_ID}   # a public client (PKCE); no client secret here
        resourceMetadata:
          resource: ${MCP_RESOURCE}
```

## Gotchas

- Register the client as public (PKCE) with the redirect URIs your MCP clients use.

## Docs

- [About MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/about/)
- [Set up MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/setup/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
