# Agentgateway authentication patterns

A one-page map of how Solo Enterprise for agentgateway (v2026.11.1) authenticates traffic, and which module in the [agentic platform demo](../workshops/agentic-platform-demo/modules/) shows each pattern.

**Interactive version:** the [auth picker](https://coryjett.github.io/solo-misc-workshops/Agentgateway-AuthN-Patterns/) lets you pick who is calling and what the backend receives, checks whether they combine, and shows the module and a config sketch.

Every request answers two questions:

- **Who is calling?** The gateway checks the caller's credential before routing (inbound).
- **What does the backend receive?** The gateway decides which credential goes upstream (outbound).

Pick one answer for each. They combine freely: for example, MCP OAuth sign-in inbound with STS delegation outbound.

## Decision flowchart

```mermaid
flowchart TD
  A{{"Who is calling?"}}
  A -->|"User signs in from an MCP client<br/>(Claude Code, VS Code)"| I1["MCP OAuth sign-in"]
  A -->|"User or agent already holds<br/>an IdP token"| I2["JWT authentication"]
  A -->|"App, script or job<br/>with no login"| I3["API keys"]
  A -->|"Workload with a<br/>client certificate"| I4["mTLS"]
  A -->|"User and workload,<br/>both required"| I5["Two credentials on one route"]
  A -->|"Your own auth or<br/>policy service decides"| I6["ext_authz"]

  I1 & I2 & I3 & I4 & I5 & I6 --> B{{"What does the<br/>backend receive?"}}

  B -->|"One shared credential<br/>(provider or service key)"| O1["Static key"]
  B -->|"The caller's token,<br/>unchanged"| O2["Passthrough"]
  B -->|"A gateway-issued token<br/>for the user"| O3["STS token exchange:<br/>impersonation"]
  B -->|"One token naming the<br/>user and the agent"| O4["STS token exchange:<br/>delegation"]
  B -->|"An Entra token for a<br/>downstream API"| O5["Entra on-behalf-of preset"]
  B -->|"The user's own account<br/>at a third-party SaaS"| C{{"When does the<br/>user consent?"}}
  C -->|"Any time, per target,<br/>on the Connectors page or on demand"| O6["Connectors"]
  C -->|"Up front, when the MCP<br/>client connects, no UI"| O7["Brokered elicitation"]

  classDef inbound fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a;
  classDef outbound fill:#dcfce7,stroke:#16a34a,color:#14532d;
  class I1,I2,I3,I4,I5,I6 inbound;
  class O1,O2,O3,O4,O5,O6,O7 outbound;
```

## Patterns

Modules marked "coming" are on branches and not yet in the modules index.

### Who is calling (inbound)

| Pattern | When to use | Module that shows it | Docs |
|---|---|---|---|
| **JWT authentication** (`jwtAuthentication`) | Callers already hold a token from your IdP; policy keys on its claims (user, groups, client) | [L2 Model access by identity](../workshops/agentic-platform-demo/modules/L2-llm-access-by-identity.md), [K2 Same agent, different user](../workshops/agentic-platform-demo/modules/K2-kagent-same-agent-different-user.md), [A1 A2A: who can call whom](../workshops/agentic-platform-demo/modules/A1-a2a-who-calls-whom.md) | [About JWT authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/about/) |
| **MCP OAuth sign-in** (`jwtAuthentication.mcp`) | MCP clients that discover the IdP and run the sign-in themselves; works with dynamic client registration or a pre-registered client | L8 Coding tools through the gateway (coming) shows a developer's own sign-in on the LLM side | [About MCP auth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/about/), [Set up MCP auth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/setup/) |
| **API keys** | Apps, scripts and batch jobs that cannot do an OIDC login but still need an identity, limits and revocation | [L7 API keys and virtual keys](../workshops/agentic-platform-demo/modules/L7-llm-api-keys.md) | [API key authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/apikey/), [API keys (LLM)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/api-keys/) |
| **Two credentials on one route** | A backend must know both the user and the approved workload acting for them | G8 Two credentials on one MCP route (coming) | [About JWT authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/about/) |
| **ext_authz** | Your own auth or policy service decides (OPA, Cedar, LDAP, token introspection) | [X2 OPA over ext_authz](../workshops/agentic-platform-demo/modules/X2-ext-authz-policy-engine.md), X3 Cedar as the policy engine (coming) | [BYO ext auth service](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/byo-ext-auth-service/) |
| **mTLS** | Workloads that present a client certificate | None in the lab | [mTLS (FrontendTLS)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/setup/listeners/mtls/) |
| **Basic auth** | Legacy clients with a username and password only | None in the lab | [Basic auth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/basic/) |

### What the backend receives (outbound)

| Pattern | When to use | Module that shows it | Docs |
|---|---|---|---|
| **Static key** | One shared credential for every caller, such as an LLM provider key that never leaves the gateway | [L7 API keys and virtual keys](../workshops/agentic-platform-demo/modules/L7-llm-api-keys.md), L8 Coding tools through the gateway (coming) | [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/key/) |
| **Passthrough** | The backend validates the caller's own token itself | None in the lab | [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/key/) |
| **STS token exchange: impersonation** | The backend needs the user's identity, but never the raw IdP token; the built-in STS issues a short-lived token for the user | [G4 Token flow: on-behalf-of](../workshops/agentic-platform-demo/modules/G4-token-flow-obo.md) | [About Solo STS token exchange](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/about/), [Impersonation](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/impersonation/) |
| **STS token exchange: delegation** | Policy and audit must see both the user (`sub`) and the agent (`act`), allowed only where the user's token permits it (`may_act`) | G9 Delegation: the user and the agent in one token (coming) | [Delegation](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/delegation/) |
| **Entra on-behalf-of preset** (`backend.entTokenExchange.entra`) | The IdP is Entra ID and a downstream API needs an Entra token for its own audience | None in the lab (the lab IdP is Keycloak) | [Microsoft Entra ID](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra/) |
| **Connectors** | Each user connects their own account at a third-party SaaS (code hosting, ticketing); one grant per MCP target; the agent never sees the credential | None yet ([G2 Down-scoped SaaS tools](../workshops/agentic-platform-demo/modules/G2-mcp-down-scoped-saas.md) shows the SaaS front door without per-user OAuth) | [About connectors](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/about/) |
| **Brokered elicitation** | The MCP client runs the upstream OAuth up front through the gateway's OAuth issuer, with no UI step | None in the lab | [About brokered elicitation](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/elicitation/brokered/about/) |

## Notes

- **Interactive elicitation is deprecated** in favour of connectors. Brokered elicitation is still supported. See [About connectors](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/about/).
- **Token exchange options side by side:** [Token exchange](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/).
- **Deeper dive on on-behalf-of:** [OBO token exchange enablement](../workshops/obo-token-exchange-enablement/).
