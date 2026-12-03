# Agentgateway authentication patterns

A map of how Solo Enterprise for agentgateway v2026.12.0 (latest) authenticates traffic, with a walkthrough per flow and the module in the [agentic platform demo](../workshops/agentic-platform-demo/modules/) that shows each pattern. The demo lab itself runs v2026.11.1; every field used here exists in both releases.

**Interactive version:** the [auth picker](https://coryjett.github.io/solo-misc-workshops/Agentgateway-AuthN-Patterns/) lets you pick who is calling and what the backend receives, checks whether they combine, and shows the walkthrough, sequence diagram, module and a config sketch.

Every request answers two questions:

- **Who is calling?** The gateway checks the caller's credential before routing (inbound).
- **What does the backend receive?** The gateway decides which credential goes upstream (outbound).

Pick one answer for each. Most combine freely, for example MCP OAuth sign-in inbound with STS impersonation outbound. The picker's matrix shows which combinations need a condition.

## Decision flowchart

```mermaid
flowchart TD
  A{{"Who is calling?"}}
  A -->|"User signs in from an MCP client<br/>(Claude Code, VS Code)"| I1["MCP OAuth sign-in"]
  A -->|"User or agent already holds<br/>an IdP token"| I2["JWT authentication"]
  A -->|"Person in a browser,<br/>no token yet"| I7["OIDC browser login"]
  A -->|"Opaque or revocable<br/>tokens"| I8["Token introspection"]
  A -->|"App, script or job<br/>with no login"| I3["API keys"]
  A -->|"Workload with a<br/>client certificate"| I4["mTLS"]
  A -->|"Mesh workload behind<br/>an ambient waypoint"| I9["Workload identity (WIMSE)"]
  A -->|"User and workload,<br/>both required"| I5["Two credentials on one route"]
  A -->|"Your own auth or<br/>policy service decides"| I6["ext_authz or OPA"]

  I1 & I2 & I7 & I8 & I3 & I4 & I9 & I5 & I6 --> B{{"What does the<br/>backend receive?"}}

  B -->|"One shared credential"| S{{"What kind?"}}
  S -->|"Key or token from a Secret"| O1["Static key<br/>(extra headers if needed)"]
  S -->|"Keypair JWT per request"| O9["Signed per-request JWT"]
  S -->|"Client certificate"| O10["Backend mTLS"]
  S -->|"Cloud service, no stored key"| O11["Cloud IAM"]
  B -->|"The caller's token,<br/>unchanged"| O2["Passthrough"]
  B -->|"A token for the user,<br/>issued by"| T{{"Which issuer?"}}
  T -->|"The Solo STS"| O3["STS impersonation"]
  T -->|"The Solo STS, naming<br/>user and agent"| O4["STS delegation<br/>(agent calls the STS)"]
  T -->|"Your IdP"| O12["Token exchange at your IdP"]
  T -->|"Entra ID"| O5["Entra on-behalf-of"]
  T -->|"Okta or Google STS"| O13["Okta or Google preset"]
  T -->|"Another organization's<br/>authorization server"| O14["Cross App Access"]
  B -->|"The user's own account<br/>at a third-party SaaS"| C{{"When does the<br/>user consent?"}}
  C -->|"Any time, per target,<br/>on the Connectors page or on demand"| O6["Connectors"]
  C -->|"Through the gateway's OAuth issuer,<br/>at connect or first call"| O7["Brokered elicitation"]

  classDef inbound fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a;
  classDef outbound fill:#dcfce7,stroke:#16a34a,color:#14532d;
  class I1,I2,I3,I4,I5,I6,I7,I8,I9 inbound;
  class O1,O2,O3,O4,O5,O6,O7,O9,O10,O11,O12,O13,O14 outbound;
```

Source: [`diagrams/decision-flowchart.mmd`](diagrams/decision-flowchart.mmd).

## Patterns

Modules marked "coming" are on branches and not yet in the modules index. Docs links point at `docs.solo.io/agentgateway/kubernetes/latest/` (currently v2026.12.0).

### Who is calling (inbound)

| Group | Pattern and field | When to use | Flow | Module | Docs |
|---|---|---|---|---|---|
| Users | **MCP OAuth sign-in** (`traffic.jwtAuthentication.mcp`) | MCP clients discover the IdP and run the sign-in themselves, with dynamic client registration or a pre-registered client | [11](flows/flow-11-mcp-oauth-dcr/), [11b](flows/flow-11b-mcp-oauth-clientid/) | None in the lab | [About MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/about/), [Set up MCP auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/auth/setup/) |
| Users | **JWT authentication** (`traffic.jwtAuthentication`) | Callers already hold a token from your IdP; policy keys on its claims (user, groups, client) | [01](flows/flow-01-oidc-auth/) | [L2](../workshops/agentic-platform-demo/modules/L2-llm-access-by-identity.md), [K2](../workshops/agentic-platform-demo/modules/K2-kagent-same-agent-different-user.md), [A1](../workshops/agentic-platform-demo/modules/A1-a2a-who-calls-whom.md), L8 Coding tools (coming) | [About JWT authentication](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/about/) |
| Users | **OIDC browser login** (`traffic.entExtAuth`, AuthConfig `oauth2.oidcAuthorizationCode`) | People in a browser with no token; the Solo ext auth service runs the code flow and keeps a session | [20](flows/flow-20-oidc-browser-login/) | None in the lab | [Authorization code](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/authorization-code/) |
| Users | **Token introspection** (`traffic.entExtAuth`, AuthConfig `oauth2.accessTokenValidation.introspection`) | Opaque tokens, or revoked tokens that must stop working at once | [21](flows/flow-21-token-introspection/) | G8 Two credentials (coming) | [Access token validation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/access-token/) |
| Apps and workloads | **API keys** (`traffic.apiKeyAuthentication`) | Apps, scripts and batch jobs that cannot do an OIDC login but still need an identity, limits and revocation | [08](flows/flow-08-api-key-auth/) | [L7 API keys and virtual keys](../workshops/agentic-platform-demo/modules/L7-llm-api-keys.md) | [API key authentication](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/apikey/), [API keys (LLM)](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/llm/api-keys/) |
| Apps and workloads | **Two credentials on one route** (`traffic.jwtAuthentication` with `location.header`, plus `traffic.entExtAuth`) | A backend must know both the user and the approved workload acting for them | [12](flows/flow-12-multi-header-auth/) | G8 Two credentials on one MCP route (coming) | [About JWT authentication](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/jwt/about/), [Access token validation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/access-token/) |
| Apps and workloads | **mTLS** (Gateway `spec.tls.frontend`) | Workloads that present a client certificate; needs Gateway API 1.5 or later (experimental channel on 1.4) | [mTLS](flows/flow-mtls/) | None in the lab | [Mutual TLS listeners](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/setup/listeners/mtls/) |
| Apps and workloads | **Workload identity (WIMSE)** (CEL `source.identity`, `traffic.entWptEnforcement`) | Mesh workloads calling through agentgateway as an ambient waypoint; waypoint only | None yet | None in the lab | [WIMSE](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/wimse/) |
| Apps and workloads | **Basic auth** (`traffic.basicAuthentication`) | Legacy clients with a username and password only | [09](flows/flow-09-basic-auth/) | None in the lab | [Basic auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/basic/) |
| Your own decision | **ext_authz** (`traffic.extAuth`) | Your own decision service answers allow or deny (OPA, Cedar) | [10](flows/flow-10-byo-ext-auth/) | [X2 OPA over ext_authz](../workshops/agentic-platform-demo/modules/X2-ext-authz-policy-engine.md), X3 Cedar (coming) | [BYO ext auth service](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/byo-ext-auth-service/) |
| Your own decision | **OPA in Solo ext auth** (`traffic.entExtAuth`, AuthConfig OPA) | Rego decisions without running your own ext_authz service | None yet | None in the lab | [About OPA](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/opa/about/) |

### What the backend receives (outbound)

| Group | Pattern and field | When to use | Flow | Module | Docs |
|---|---|---|---|---|---|
| Shared credential | **Static key** (`backend.auth.secretRef`, or `policies.auth.secretRef` on a model or backend) | One shared credential for every caller, such as an LLM provider key that never leaves the gateway | [06](flows/flow-06-static-secret/), [07](flows/flow-07-claim-based-mapping/) (per-claim) | [L7](../workshops/agentic-platform-demo/modules/L7-llm-api-keys.md), L8 Coding tools (coming) | [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/key/) |
| Shared credential | **Extra credential headers** (`backend.auth.credentials[]`) | The backend wants two or more credentials in different headers | [06](flows/flow-06-static-secret/) | None in the lab | [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/key/) |
| Shared credential | **Signed per-request JWT** (`backend.auth.jwtSign`) | Upstreams that require keypair JWTs per request (for example some data platform SQL APIs) | [18](flows/flow-18-jwt-sign/) | None in the lab | [Signed JWT](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/jwt-sign/) |
| Shared credential | **Backend mTLS** (`backend.tls.mtlsCertificateRef`) | The upstream requires a client certificate; from a Secret, or from files on the proxy pod since v2026.12.0 | [19](flows/flow-19-backend-mtls/) | None in the lab | [Backend TLS](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backendtls/) |
| The user's identity | **Passthrough** (`backend.auth.passthrough`) | The backend validates the caller's own JWT itself; forwards only a JWT that JWT authentication validated | [05](flows/flow-05-passthrough/) | None in the lab | [Static keys and passthrough](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/key/) |
| The user's identity | **STS token exchange: impersonation** (`backend.tokenExchange`) | The backend needs the user's identity, but never the raw IdP token; the Solo STS issues a short-lived token for the user | [02b](flows/flow-02b-obo-impersonation/), [13](flows/flow-13-gateway-mediated-exchange/) | [G4 Token flow: on-behalf-of](../workshops/agentic-platform-demo/modules/G4-token-flow-obo.md) | [About Solo STS](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/about/), [Impersonation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/impersonation/) |
| The user's identity | **STS token exchange: delegation** (STS Helm `tokenExchange` settings, plus `jwtAuthentication` trusting the STS issuer) | Policy and audit must see both the user (`sub`) and the agent (`act`). Your agent calls the STS itself, allowed only where the user's token permits it (`may_act`); the gateway validates the result | [02a](flows/flow-02a-obo-delegation/) | G9 Delegation (coming) | [Delegation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/delegation/) |
| The user's identity | **Token exchange at your IdP** (`backend.auth.oauthTokenExchange`) | Your IdP (Keycloak, Okta, Auth0, ZITADEL) issues the backend token: RFC 8693 token exchange or RFC 7523 JWT bearer, optionally with an actor token | [15](flows/flow-15-oauth-token-exchange/), [13](flows/flow-13-gateway-mediated-exchange/) | None in the lab | [Token exchange](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/), [Standard](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/standard/), [JWT bearer](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/jwt-bearer/) |
| Cloud and external | **Cloud IAM** (`backend.auth.aws`, `.azure`, `.gcp`; `backend.entAws` for role chains) | Bedrock, Vertex AI, Azure OpenAI and other cloud APIs with the gateway's own workload identity, no stored key | [14](flows/flow-14-cloud-iam/) | None in the lab | [Cloud providers](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/), [AWS role chaining](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/aws-assume-role-chain/) |
| Cloud and external | **Entra on-behalf-of preset** (`backend.entTokenExchange.entra`) | The IdP is Entra ID and a downstream API (Graph, Azure AI Foundry, your own) needs an Entra token for its own audience | [17](flows/flow-17-entra-obo/) | None in the lab (the lab IdP is Keycloak) | [Microsoft Entra ID](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/entra/), [Azure AI Foundry](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/entra-foundry/) |
| Cloud and external | **Okta and Google presets** (`backend.entTokenExchange.okta`, `.google`) | Okta on-behalf-of for the backend's audience; Google STS (Workload Identity Federation) so Google Cloud sees the end user | [16](flows/flow-16-okta-google-presets/) | None in the lab | [Okta](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/okta/), [Google Cloud](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/google/) |
| Cloud and external | **Cross App Access** (`backend.auth.crossAppAccess`, `backend.entCrossAppAccess` for SAML) | Call another organization's API as the signed-in user (ID-JAG). Based on an IETF draft; both servers must support it | [22](flows/flow-22-cross-app-access/) | None in the lab | [Cross App Access](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/cross-app-access/) |
| Per-user SaaS | **Connectors** (`backend.entConnector`) | Each user connects their own SaaS account (code hosting, ticketing); one grant per MCP target; the agent never sees the credential. Needs the identity service | [03](flows/flow-03-connectors/) | None yet ([G2](../workshops/agentic-platform-demo/modules/G2-mcp-down-scoped-saas.md) shows the SaaS front door without per-user OAuth) | [About connectors](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/connectors/about/), [Identity service](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/install/identity-service/about/) |
| Per-user SaaS | **Brokered elicitation** (`backend.entElicitation.brokered`, plus `backend.entTokenExchange.solo.elicitation`) | The gateway's OAuth issuer runs the upstream OAuth: up front when an MCP client connects, or on the first call from an agent that already holds an IdP token | [04b](flows/flow-04b-brokered-eager-consent/), [04](flows/flow-04-brokered-elicitation/) | None in the lab | [About brokered elicitation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/about/), [Agent flow](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/agent/) |

**Not available natively:** OAuth client credentials, where the gateway fetches its own token with a client ID and secret. v2026.12.0 has no backend auth method for that grant; use a static key, a signed JWT or cloud IAM.

## Flows

Each flow folder has a short walkthrough (when to use, sequence diagram, config sketch, gotchas, docs) and a runnable `example/`. The `.mmd` files in [`diagrams/`](diagrams/) are the diagram sources.

| Flow | Side | What it shows |
|---|---|---|
| [01 JWT authentication](flows/flow-01-oidc-auth/) | Inbound | Validate a token the caller already holds from your IdP |
| [08 API keys](flows/flow-08-api-key-auth/) | Inbound | Apps and jobs authenticate with keys stored in Secrets |
| [09 Basic auth](flows/flow-09-basic-auth/) | Inbound | Username and password against htpasswd hashes |
| [10 Your own ext_authz](flows/flow-10-byo-ext-auth/) | Inbound | Your decision service answers allow or deny |
| [11 MCP OAuth with DCR](flows/flow-11-mcp-oauth-dcr/) | Inbound | MCP clients register and sign in through the gateway |
| [11b MCP OAuth with a client ID](flows/flow-11b-mcp-oauth-clientid/) | Inbound | Same, with a fixed pre-registered public client |
| [12 Two credentials](flows/flow-12-multi-header-auth/) | Inbound | Workload JWT and user token on one route, both required |
| [mTLS](flows/flow-mtls/) | Inbound | Client certificates at the listener |
| [20 OIDC browser login](flows/flow-20-oidc-browser-login/) | Inbound | The ext auth service runs the code flow and keeps a session |
| [21 Token introspection](flows/flow-21-token-introspection/) | Inbound | Live token checks with the IdP |
| [02a STS delegation](flows/flow-02a-obo-delegation/) | Outbound | The agent exchanges at the STS; the gateway validates user plus agent |
| [02b STS impersonation](flows/flow-02b-obo-impersonation/) | Outbound | The gateway swaps the IdP token for an STS-signed one |
| [03 Connectors](flows/flow-03-connectors/) | Outbound | Per-user SaaS credentials from the identity service |
| [04 Brokered elicitation: agent flow](flows/flow-04-brokered-elicitation/) | Outbound | An agent with an IdP token gets a consent link on first call |
| [04b Brokered elicitation: chained consent](flows/flow-04b-brokered-eager-consent/) | Outbound | IdP login and upstream consent when the MCP client connects |
| [05 Passthrough](flows/flow-05-passthrough/) | Outbound | The validated JWT is re-added for the backend |
| [06 Static key](flows/flow-06-static-secret/) | Outbound | One shared credential, plus extra headers |
| [07 Claim-based mapping](flows/flow-07-claim-based-mapping/) | Outbound | A CEL transformation picks the credential from claims |
| [13 Gateway-mediated exchange](flows/flow-13-gateway-mediated-exchange/) | Outbound | Built-in STS versus an external authorization server |
| [14 Cloud IAM](flows/flow-14-cloud-iam/) | Outbound | AWS, Azure and Google Cloud with the gateway's identity |
| [15 Token exchange at your IdP](flows/flow-15-oauth-token-exchange/) | Outbound | RFC 8693 or JWT bearer at an authorization server you choose |
| [16 Okta and Google presets](flows/flow-16-okta-google-presets/) | Outbound | Provider presets for Okta on-behalf-of and Google STS |
| [17 Entra on-behalf-of](flows/flow-17-entra-obo/) | Outbound | Entra issues a token for the downstream API |
| [18 Signed per-request JWT](flows/flow-18-jwt-sign/) | Outbound | The gateway signs a short-lived JWT per request |
| [19 Backend mTLS](flows/flow-19-backend-mtls/) | Outbound | The gateway presents a client certificate upstream |
| [22 Cross App Access](flows/flow-22-cross-app-access/) | Outbound | ID-JAG across organizations (draft spec) |

## Notes

- **Deprecated, still working:**
  - Interactive elicitation (`entElicitation.interactive`) and `backend.tokenExchange.elicitation`: use connectors. Brokered elicitation is still supported.
  - `backend.tokenExchange.entra`: use the `entTokenExchange.entra` preset, which runs in the proxy instead of the STS.
  - `backend.mcp.authentication`: use `traffic.jwtAuthentication.mcp`.
  - STS Helm `subjectValidator`, `actorValidator` and `apiValidator` (singular): use the plural validator settings.
- **Gateway-mediated exchange is impersonation.** `backend.tokenExchange` never sends an actor token, so the STS token has no `act` claim. Delegation needs the agent to call the STS ([Flow 02a](flows/flow-02a-obo-delegation/)), or `actorToken` on `oauthTokenExchange` with an external server.
- **Exchanges do not validate the incoming token.** Keep `jwtAuthentication` with `preserveToken: true` on the route.
- **Token exchange options side by side:** [Token exchange](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/).
- **Deeper dive on on-behalf-of:** [OBO token exchange enablement](../workshops/obo-token-exchange-enablement/).
