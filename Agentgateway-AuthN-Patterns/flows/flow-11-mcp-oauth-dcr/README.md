# Flow 11: MCP OAuth sign-in with dynamic client registration

**Inbound.** An MCP client discovers the IdP through the gateway, registers itself, signs the user in and calls with the resulting JWT.

## When to use

- Users connect MCP clients (Claude Code, VS Code, Cursor) without pre-registering each client at the IdP.
- The IdP is one the gateway adapts for MCP: Auth0, Keycloak, Okta, Descope, Authentik or Entra.

## Sequence

```mermaid
sequenceDiagram
    participant MC as MCP client
    participant GW as agentgateway
    participant IdP as Identity provider
    participant M as MCP server
    MC->>GW: MCP request, no token
    GW-->>MC: 401 + protected resource metadata URL
    MC->>GW: GET /.well-known/oauth-protected-resource
    GW-->>MC: Resource metadata (authorization server)
    MC->>GW: Dynamic client registration
    GW->>IdP: Register client (adapted for the IdP)
    IdP-->>MC: client_id (via gateway)
    MC->>IdP: Authorization code + PKCE (user signs in)
    IdP-->>MC: Access token (JWT)
    MC->>GW: MCP request + Bearer JWT
    GW->>GW: Validate (jwtAuthentication providers)
    GW->>M: MCP request
    M-->>MC: Result (via gateway)
```

Diagram source: [`diagrams/flow-11-mcp-oauth-dcr.mmd`](../../diagrams/flow-11-mcp-oauth-dcr.mmd)

## Config sketch

Source: Docs (Set up MCP auth), not the lab.

```yaml
  traffic:
    jwtAuthentication:
      mode: Strict
      providers: [ ... ]           # same provider block as Flow 01
      mcp:
        provider: Keycloak         # Auth0, Keycloak, Okta, Descope, Authentik or Entra
        resourceMetadata:          # served at the MCP OAuth discovery endpoints
          resource: ${MCP_RESOURCE}
          scopesSupported: [ email ]
          bearerMethodsSupported: [ header ]
```

## Gotchas

- The HTTPRoute must also route the discovery paths for the resource and authorization server metadata.
- `backend.mcp.authentication` is deprecated; use `traffic.jwtAuthentication.mcp` (the two are mutually exclusive).
- Other IdPs may work but are not tested; most IdPs do not follow the MCP OAuth spec without the gateway's adaptation.

## Docs

- [About MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/about/)
- [Set up MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/setup/)
- [Keycloak](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/keycloak/)
- [Entra ID](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/entra/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
