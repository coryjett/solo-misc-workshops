# OBO Token Exchange: Enablement

Zero-to-implementation enablement on On-Behalf-Of (OBO) token exchange with [Solo Enterprise for agentgateway](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/). Takes someone from no knowledge of token exchange to implementing and troubleshooting it.

**Version:** Solo Enterprise for agentgateway v2026.11.1 (the 2026.11 LTS). Updated December 2026.

## Who This Is For

- SEs and SAs who need to understand, demo, or implement OBO token exchange
- Anyone evaluating agentgateway's security capabilities for agentic architectures

## Learning Path

| Step | Topic | What You'll Learn |
|------|-------|-------------------|
| 0 | What changed in 2026.11.1 | Connectors, the Entra preset, generic proxy-side exchange, STS changes |
| 1 | Prerequisites | OAuth 2.0, JWTs, OIDC, JWKS caching: the building blocks |
| 2 | Why Token Exchange? | The problem it solves (forwarded tokens vs shared service accounts) |
| 3 | Overview + Architecture | High-level diagram, how the built-in STS fits in |
| 4 | Delegation vs Impersonation | The two exchange modes and when to use each |
| 5 | Gateway-Mediated vs Agent-Initiated | Who calls the STS: zero code changes vs full control |
| 6 | End-to-End Walkthrough | Concrete scenario: Alice, an agent, and an MCP server |
| 7 | STS Configuration | Deployment examples, plus connectors for upstream OAuth credentials |
| 8 | Hands-on | [Module G4](../agentic-platform-demo/modules/G4-token-flow-obo.md): gateway-mediated impersonation. Delegation module G9 is coming. |
| 9 | Customer Conversations | Discovery questions, pattern selection, objection handling |
| 10 | Provider Integration | Okta, Entra ID, Keycloak, and 4 other providers |
| 11 | Troubleshooting | Common errors, debug commands, checklist |

## What's Covered

**[OBO Token Exchange](OBO-Token-Exchange.md)**: one guide covering:

**Foundations**
- OAuth 2.0, JWT structure and validation, OIDC, JWKS caching (5-min default refresh), what an STS is
- Why token exchange matters for agentic architectures

**Core concepts**
- How the built-in STS works (RFC 8693)
- Delegation (`sub` + `act`, nested `act` for agent chains) vs impersonation (token swap)
- Gateway-mediated vs agent-initiated exchange
- Audience, scopes (narrowing, `invalid_scope`) and token lifetime
- The three STS validator lists (subject, actor, API)

**Implementation**
- Built-in STS: gateway-mediated, agent-initiated, non-MCP backend
- External authorization servers in the proxy: `backend.auth.oauthTokenExchange`
- Microsoft Entra ID: the `entTokenExchange.entra` preset
- Upstream OAuth credentials: connectors (replace interactive elicitation)
- Tool authorization with CEL on OBO claims

**Operational**
- Troubleshooting: exchange not triggering, STS 400/401, downstream rejection, CEL denials
- Debug commands and a 7-step checklist

**Customer-facing**
- 8 discovery questions, a pattern decision tree, 7 scenario recommendations, objection handling
- JWT vs opaque token trade-offs (FAQ)

**Provider integration**
- Keycloak, Okta, Entra ID, Google Cloud STS, Auth0, Ory Hydra, PingFederate
- Provider comparison table and integration decision tree

## Related

- [Module G4: OBO via the gateway token service](../agentic-platform-demo/modules/G4-token-flow-obo.md): the user's identity reaches the backend as an STS-issued token
- Module G9 (delegation): coming

## References

- [Token exchange options](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/)
- [About the Solo STS](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/about/)
- [Microsoft Entra ID OBO](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra/)
- [Connectors](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/about/)
- [RFC 8693: OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)
- [RFC 7662: Token Introspection](https://datatracker.ietf.org/doc/html/rfc7662)
- [Setting up A2A OAuth User Delegation (Blog)](https://www.solo.io/blog/setting-up-a2a-oauth-user-delegation)
- [MCP Authorization Patterns for Upstream API Calls (Blog)](https://www.solo.io/blog/mcp-authorization-patterns)
