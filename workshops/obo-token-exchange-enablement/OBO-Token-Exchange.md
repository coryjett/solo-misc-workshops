# OBO Token Exchange in Agent Gateway

> **Version:** Solo Enterprise for agentgateway v2026.11.1 (the 2026.11 LTS). Updated December 2026.
> **Documentation:** [Token exchange options](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/) · [About the STS](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/about/) · [STS impersonation](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/impersonation/) · [STS delegation](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/delegation/) · [Entra OBO](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra/) · [Connectors](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/about/)
> **API:** [Enterprise API reference](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/reference/api/solo/) · [Helm reference](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/reference/helm/)
> **Standard:** [RFC 8693: OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)

## What changed in 2026.11.1

This guide was first written for the 2.2.x release. These changes matter most:

- **Connectors replace interactive elicitation.** Per-user upstream OAuth credentials (a user's own GitHub token, for example) now come from connectors: `entConnector`, the identity service and the **Connectors** page. The old `tokenExchange.elicitation` and `entElicitation.interactive` are deprecated. Brokered elicitation stays.
- **Entra on-behalf-of preset:** `backend.entTokenExchange.entra`. The proxy calls Entra directly; no STS. The old `backend.tokenExchange.entra` is deprecated.
- **Generic exchange in the proxy:** `backend.auth.oauthTokenExchange` sends RFC 8693 (or JWT bearer) requests to any token endpoint, such as Okta or Keycloak. Presets: `entTokenExchange.okta` and `entTokenExchange.google`.
- **Built-in STS:** delegation with actor tokens, `may_act`, and nested `act` claims for agent chains.
  - Requested scopes must be held by the subject token, or the STS returns `invalid_scope` (2026.11.0).
  - `tokenExpiration` is a maximum, default `1h`. A token never outlives the subject or actor token.
  - STS validators are lists: `subjectValidators`, `actorValidators`, `apiValidators`. The singular forms are deprecated.
  - `actorValidators[].k8sConfig.audiences` adds a Kubernetes TokenReview of each actor token (2026.11.1).
- **Inbound JWT:** `backend.mcp.authentication` is deprecated. Use `traffic.jwtAuthentication` (with `mcp:` for MCP OAuth discovery). When the proxy exchanges the token afterwards, set `preserveToken: true`.
- **Tool authorization:** `backend.mcp.authorization` with CEL rules over `jwt.*` and `mcp.tool.*`.
- **Hands-on:** the Flow 13 labs are retired. Gateway-mediated impersonation runs in [module G4](../agentic-platform-demo/modules/G4-token-flow-obo.md) of the agentic platform demo. A delegation module (G9) is coming.

---

## Learning Path

This guide takes you from foundational concepts to implementation. If you're new to token exchange, read in order. If you already understand OAuth/JWT basics, skip to [Why Token Exchange?](#why-token-exchange).

| Step | Section | What You'll Learn |
|------|---------|-------------------|
| 1 | [Prerequisites](#prerequisites) | OAuth 2.0, JWTs, OIDC — the building blocks |
| 2 | [Why Token Exchange?](#why-token-exchange) | The problem token exchange solves |
| 3 | [Overview](#overview) | How AGW's built-in STS fits in |
| 4 | [Delegation vs Impersonation](#delegation-dual-identity) | The two exchange modes and when to use each |
| 5 | [Gateway-Mediated vs Agent-Initiated](#gateway-mediated-vs-agent-initiated-exchange) | Who calls the STS and why it matters |
| 6 | [End-to-End Walkthrough](#end-to-end-walkthrough) | Concrete scenario with Alice, an agent, and an MCP server |
| 7 | [STS Configuration](#sts-configuration) | Copy-paste deployment examples |
| 8 | **Hands-on** | [Module G4](../agentic-platform-demo/modules/G4-token-flow-obo.md): gateway-mediated impersonation. Delegation module G9 is coming. |
| 9 | [Customer Conversation Guide](#customer-conversation-guide) | Discovery questions, pattern selection, objection handling |
| 10 | [External IdP / STS Provider Guide](#external-idp--sts-provider-guide) | Integrating with Okta, Entra ID, etc. |
| 11 | [Troubleshooting](#troubleshooting) | Common errors and how to fix them |

---

## Table of Contents

0. [What changed in 2026.11.1](#what-changed-in-2026111)
1. [Prerequisites](#prerequisites)
2. [Why Token Exchange?](#why-token-exchange)
3. [Overview](#overview)
   - [The Big Picture](#the-big-picture)
   - [How Token Exchange Relates to JWT Auth and MCP Auth](#how-token-exchange-relates-to-jwt-auth-and-mcp-auth)
4. [How the STS Works](#how-the-sts-works)
5. [Delegation (Dual Identity)](#delegation-dual-identity)
6. [Impersonation (Token Swap)](#impersonation-token-swap)
7. [Gateway-Mediated vs Agent-Initiated Exchange](#gateway-mediated-vs-agent-initiated-exchange)
   - [Gateway-Mediated Exchange (ExchangeOnly)](#gateway-mediated-exchange-exchangeonly)
   - [Agent-Initiated Exchange](#agent-initiated-exchange)
   - [How the Agent Discovers the STS](#how-the-agent-discovers-the-sts)
8. [Audience, Scopes, and Claim Generation](#audience-scopes-and-claim-generation)
9. [STS Configuration](#sts-configuration)
   - [Deployment Examples](#deployment-examples)
   - [Upstream OAuth Credentials: Connectors](#upstream-oauth-credentials-connectors)
10. [Downstream Policy Enforcement](#downstream-policy-enforcement)
11. [End-to-End Walkthrough](#end-to-end-walkthrough)
12. [Troubleshooting](#troubleshooting)
13. [Customer Conversation Guide](#customer-conversation-guide)
14. [FAQ: Why JWTs and Not Opaque Tokens?](#faq-why-jwts-and-not-opaque-tokens)
15. [External IdP / STS Provider Guide](#external-idp--sts-provider-guide)
16. [Glossary](#glossary)
17. [Reference](#reference)

---

## Prerequisites

This section covers the foundational concepts you need to understand before diving into token exchange. If you're already comfortable with OAuth 2.0, JWTs, and OIDC, skip to [Why Token Exchange?](#why-token-exchange).

### What Is OAuth 2.0?

OAuth 2.0 is an authorization framework that lets applications access resources on behalf of a user without the user sharing their password. Instead of handing over credentials, the user logs in to an **authorization server** (like Keycloak, Okta, or Entra ID), which issues a **token** — a temporary credential that proves the user said "yes, this app can act for me."

The key participants:

| Role | What It Does | Example |
|------|-------------|---------|
| **Resource Owner** | The user who owns the data | Alice |
| **Client** | The app requesting access | A chat agent, Claude Code, VS Code |
| **Authorization Server** | Issues tokens after the user authenticates | Keycloak, Okta, Entra ID |
| **Resource Server** | The API that holds the data | An MCP server, a REST API |

The most common flow for web/desktop apps is the **Authorization Code Flow**:

```
1. User clicks "Login" → app redirects to authorization server
2. User enters credentials → authorization server validates
3. Authorization server redirects back with a one-time "code"
4. App exchanges the code for tokens (access token + refresh token)
5. App uses the access token to call APIs
```

> **Further reading:** [OAuth 2.0 Simplified](https://www.oauth.com/) · [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749)

### What Is a JWT?

A **JSON Web Token (JWT)** is a compact, URL-safe way to represent claims (statements about a user) as a signed JSON object. Most OAuth 2.0 access tokens in modern systems are JWTs.

A JWT has three parts separated by dots: `Header.Payload.Signature`

```
eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2tleWNsb2FrLmV4YW1wbGUuY29tIiwic3ViIjoiYWxpY2UiLCJleHAiOjE3MTIxOTI0MDB9.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
│              │                                                                                                            │
└─ Header      └─ Payload (claims)                                                                                          └─ Signature
   (algorithm)    (who, what, when)                                                                                            (proves it's authentic)
```

Each part is Base64URL-encoded JSON. You can decode the payload to see the claims:

```json
{
  "iss": "https://keycloak.example.com/realms/my-realm",   // Issuer — who signed this token
  "sub": "alice",                                           // Subject — who this token is about
  "aud": "my-app",                                          // Audience — who this token is for
  "exp": 1712192400,                                        // Expiration — when it expires (Unix timestamp)
  "iat": 1712188800,                                        // Issued At — when it was created
  "scope": "openid profile email"                           // Scopes — what permissions were granted
}
```

**Why JWTs matter for token exchange:** The STS takes a JWT from one issuer (your IdP) and produces a new JWT from a different issuer (the STS itself). The downstream service only needs to trust the STS's signing key — it doesn't need to know about your IdP.

**How JWT validation works:** The receiver fetches the issuer's public keys from a **JWKS (JSON Web Key Set)** endpoint (e.g., `https://keycloak.example.com/.well-known/jwks.json`), then verifies the token's signature cryptographically. This is a **local operation** — no network call to the issuer per request. If the signature matches, the issuer matches, and the token isn't expired, it's valid.

**JWKS caching and refresh:** The gateway does **not** call the IdP on every request. It caches the JWKS keys and refreshes them periodically:

```
Timeline:
  t=0     Gateway starts, fetches JWKS from IdP ──► caches keys locally
  t=0-5m  All JWT validation uses cached keys (no network calls)
  t=5m    Cache expires ──► next request triggers a JWKS refetch
  t=5m+   New keys cached, validation continues locally
```

In Solo Enterprise for Agent Gateway (Envoy-based data plane):
- **Default cache duration: 5 minutes** — after 5 minutes, the cached JWKS expires and is refetched on the next request
- Configurable via `cacheDuration` on the `RemoteJwks` spec (e.g., `cacheDuration: 10m` for less frequent refetching)
- **`asyncFetch` option:** Pre-fetches JWKS in the main thread before the listener activates, so keys are ready when the first request arrives (avoids pausing initial requests). When enabled, refetching also happens in the background when the cache expires.
- **Key rotation:** When an IdP rotates its signing keys, the new keys are picked up on the next cache refresh (within the `cacheDuration` window). There's no per-request overhead — hundreds of thousands of requests are validated against the same cached keyset.

This is a critical difference from opaque tokens: JWT validation is a **local cryptographic check** (microseconds, no availability dependency), while opaque token introspection requires a **network round-trip to the IdP on every request** (milliseconds + the IdP must be available).

> **Try it:** Paste any JWT into [jwt.io](https://jwt.io) to decode it. · **Spec:** [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519)

### What Is OIDC?

**OpenID Connect (OIDC)** is an identity layer built on top of OAuth 2.0. While OAuth 2.0 only handles **authorization** ("can this app access this resource?"), OIDC adds **authentication** ("who is this user?").

OIDC introduces:
- An **ID Token** — a JWT that contains the user's identity (name, email, etc.)
- A **UserInfo endpoint** — an API the app can call to get more user details
- A **discovery document** — a well-known URL (`/.well-known/openid-configuration`) that tells the client where all the endpoints are

In the context of Agent Gateway and token exchange, OIDC is how the **user authenticates initially** — the Authorization Code Flow produces a JWT that the STS then exchanges.

> **Further reading:** [OpenID Connect Explained](https://connect2id.com/learn/openid-connect)

### What Is an STS?

A **Security Token Service (STS)** is a server that exchanges one token for another. You send it a token you already have (the **subject token**), and it gives you back a new token with different properties — different issuer, different claims, different audience.

**RFC 8693** defines the standard protocol for token exchange. The request looks like:

```
POST /oauth2/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<the-token-you-have>
&subject_token_type=urn:ietf:params:oauth:token-type:jwt
```

The STS validates the subject token (checks signature, issuer, expiration), then issues a new token signed with its own key.

**Agent Gateway has a built-in STS** on the control plane at port `7777`. You can also use an external STS (Keycloak, Okta, PingFederate, etc.) — the protocol is the same.

### Key Concepts Summary

Before proceeding, make sure you're comfortable with these:

| Concept | One-liner |
|---------|-----------|
| **OAuth 2.0** | Framework for delegated authorization — apps get tokens instead of passwords |
| **JWT** | Signed JSON token with claims (`sub`, `iss`, `aud`, `exp`) — verifiable without calling the issuer |
| **JWKS** | Public key endpoint the receiver uses to verify JWT signatures locally |
| **OIDC** | Identity layer on OAuth 2.0 — adds "who is this user?" to "what can they access?" |
| **STS** | Server that exchanges one token for another — takes an IdP token, issues an OBO token |
| **Claims** | Key-value pairs inside a JWT — `sub` (who), `iss` (signed by), `aud` (intended for), `exp` (valid until) |
| **IdP** | Identity Provider — the system users log into (Keycloak, Okta, Entra ID, Auth0) |

---

## Why Token Exchange?

Without token exchange, you have two bad options for authenticating agent-to-service calls:

**Option 1: Forward the user's IdP token directly.** The agent passes the user's Keycloak/Okta JWT straight to the downstream MCP server or API.

Problems:
- The downstream must trust and validate tokens from **every** IdP in your organization
- The user's token may contain sensitive IdP-specific claims (`realm_access`, `session_state`) that leak to downstream services
- There's no way to know **which agent** made the call — was it the chat agent? The data pipeline? A rogue script?
- Tokens can be replayed against any service — they aren't scoped to a specific downstream

**Option 2: Use a shared service account.** The agent authenticates with its own static credential, ignoring the user's identity entirely.

Problems:
- All requests look like they came from the same "service account" — you lose all user attribution
- No per-user access control is possible downstream
- Audit logs are useless — you can't tell who did what

**Token exchange solves both problems.** The STS takes the user's IdP token and issues a new, clean JWT that:
- Is signed by a **single trusted issuer** (the STS) — downstream services only need to trust one issuer
- Contains the **user's identity** (`sub`) so per-user policies and audit trails work
- Optionally contains the **agent's identity** (`act`) so you can enforce per-agent policies
- Is **scoped to a specific downstream** (`aud`) so it can't be replayed against other services
- **Strips IdP-specific claims** so internal IdP structure doesn't leak

---

## Overview

Solo Enterprise for Agent Gateway includes a **built-in Security Token Service (STS)** that implements RFC 8693 (OAuth 2.0 Token Exchange). The STS runs on the control plane at port `7777` and enables agents and services to act on behalf of users through token delegation — without requiring your identity provider (IdP) to natively support RFC 8693.

### The Big Picture

Here's the high-level architecture showing how all the pieces fit together:

```
                                      AGENT GATEWAY CLUSTER
                                ┌────────────────────────────────────────────────────────┐
                                │                                                        │
  ┌──────────┐                  │  ┌──────────────────────┐    ┌─────────────────────┐   │   ┌──────────────┐
  │          │   1. Login       │  │   DATA PLANE         │    │  CONTROL PLANE      │   │   │              │
  │  User    │ ◄───────────►    │  │   (Proxy)            │    │                     │   │   │  Downstream  │
  │          │   (OIDC/OAuth)   │  │                      │    │  ┌───────────────┐  │   │   │  Service     │
  └────┬─────┘                  │  │  Receives client JWT │    │  │  Built-in STS │  │   │   │  (MCP, API)  │
       │                        │  │         │            │    │  │  (:7777)      │  │   │   │              │
       │ 2. Request + JWT       │  │         │ 3. Exchange│    │  │               │  │   │   │  Validates   │
       ▼                        │  │         ▼            │    │  │  Validates    │  │   │   │  OBO JWT     │
  ┌──────────┐                  │  │  ┌──────────────┐    │    │  │  user JWT     │  │   │   │  against     │
  │          │  ──────────────► │  │  │ Calls STS    │ ───┼──► │  │  (JWKS)       │  │   │   │  STS JWKS    │
  │  Agent   │                  │  │  │ with user    │    │    │  │               │  │   │   │              │
  │          │                  │  │  │ JWT as       │ ◄──┼─── │  │  Issues       │  │   │   │  sub=alice   │
  └──────────┘                  │  │  │ subject_token│    │    │  │  OBO JWT      │  │   │   │  act=agent   │
                                │  │  └──────┬───────┘    │    │  │  (sub+act)    │  │   │   │  (if deleg.) │
                                │  │         │            │    │  └───────────────┘  │   │   │              │
                                │  │         │ 4. Forward │    │                     │   │   └──────────────┘
                                │  │         │    OBO JWT │    │  JWKS at            │   │          ▲
                                │  │         ▼            │    │  /.well-known/      │   │          │
                                │  │  ───────────────────────────────────────────────┼───┼──────────┘
                                │  │                      │    │  jwks.json          │   │   5. OBO JWT
                                │  └──────────────────────┘    └─────────────────────┘   │
                                │                                                        │
                                └────────────────────────────────────────────────────────┘

  ┌──────────────┐
  │              │
  │  IdP         │  Keycloak, Okta, Entra ID, Auth0 — issues the original user JWT
  │  (External)  │  STS fetches its JWKS to validate user tokens
  │              │
  └──────────────┘
```

**The flow in five steps:**

1. **User authenticates** with an Identity Provider (Keycloak, Okta, etc.) via OIDC → gets a JWT
2. **Agent sends a request** to Agent Gateway with the user's JWT in the `Authorization` header
3. **Gateway proxy exchanges the token** — calls the built-in STS with the user's JWT as the `subject_token`
4. **STS validates and issues an OBO JWT** — verifies the user's JWT against the IdP's JWKS, then signs a new token with `sub` (user) and optionally `act` (agent)
5. **Downstream receives the OBO JWT** — validates it against the STS's JWKS (one issuer to trust, not every IdP)

The result: the downstream service never sees the original IdP token, trusts a single issuer, and gets clean claims without IdP-specific noise.

The STS supports two exchange modes that differ in whether the **agent's identity** is preserved in the resulting token:

| Mode | Actor Token | `act` Claim | Use Case |
|---|---|---|---|
| **Delegation** | Required (K8s SA token) | Present (`sub` + `iss` of agent) | Policies need both user AND agent identity |
| **Impersonation** | Not provided | Absent | Downstream sees only the user, agent is transparent |

Both modes work identically across MCP and non-MCP (LLM, HTTP) downstreams — the STS generates the same JWT structure regardless of backend type. The difference is in who calls the STS — the proxy (gateway-mediated) or the agent (agent-initiated).

### How Token Exchange Relates to JWT Auth and MCP Auth

Token exchange is **not** an authentication method. It is a **token transformation layer**: it takes a JWT the client already has and swaps it for an OBO JWT before the request reaches the downstream. It sits next to [JWT authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/about/) and [MCP auth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/about/), and the two interact.

**There are two separate concerns:**

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                                                                             │
│  1. CLIENT-SIDE                     2. GATEWAY-SIDE                         │
│     "How does the client            "What does the gateway do                │
│      get a token?"                   with that token?"                       │
│                                                                             │
│  ┌───────────────────────┐          ┌────────────────────────────────────┐  │
│  │ MCP OAuth + DCR       │          │                                    │  │
│  │ OIDC (Auth Code Flow) │ ──JWT──► │ Option A: JWT Auth / MCP Auth      │  │
│  │ API Key               │          │   (validate + forward as-is)       │  │
│  │ mTLS                  │          │                                    │  │
│  │                       │          │ Option B: Token exchange            │  │
│  │                       │          │   (STS validates + issues OBO JWT)  │  │
│  └───────────────────────┘          └────────────────────────────────────┘  │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

**Who validates what:**

- **The gateway validates the inbound token**, the one the client sent. Use `traffic.jwtAuthentication` with your IdP's issuer and JWKS. For MCP clients that discover auth through the MCP authorization spec, add `jwtAuthentication.mcp`. The older `backend.mcp.authentication` is deprecated.
- **The exchange happens after that**, on the way to the backend. With the Solo STS, the STS's `subjectValidators` check the IdP token again.
- **The downstream validates the OBO token.** An MCP server or API that you own trusts the STS issuer and its JWKS.

| Scenario | Gateway validates (inbound) | Downstream receives |
|---|---|---|
| JWT auth only, no exchange | IdP token | The IdP token (only with `preserveToken: true` or `backendAuth.passthrough`; stripped by default) |
| Gateway-mediated exchange | IdP token, with `preserveToken: true` | STS-signed OBO token |
| Agent-initiated exchange | STS-signed token from the agent | The same STS-signed token |

**Set `preserveToken: true`.** JWT authentication strips the token after validation. Without it, the proxy's `backend.tokenExchange` finds no subject token. The [G4 module](../agentic-platform-demo/modules/G4-token-flow-obo.md) runs this way. JWT auth in front of the exchange is optional, but it rejects bad tokens at the gateway and gives CEL rules the user's claims (`jwt.*`).

**What token exchange does not replace:** the client-side flow that gets the JWT in the first place, such as [MCP OAuth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/about/) or OIDC sign-in.

**Example: MCP OAuth with gateway-mediated exchange**

1. The MCP client discovers the gateway's auth metadata, signs in at the IdP and gets an IdP JWT (`jwtAuthentication.mcp`).
2. The client sends the MCP request with the IdP JWT.
3. The gateway validates it (`jwtAuthentication`, `preserveToken: true`) and applies tool authorization on `jwt.*`.
4. The proxy calls the STS with the IdP JWT as `subject_token`. The STS issues an OBO JWT.
5. The proxy forwards the request with the OBO JWT. The MCP server validates it against the STS issuer.

---

## How the STS Works

### Architecture

```
                          ┌──────────────────────────────┐
                          │  Control Plane (:7777)       │
                          │  ┌────────────────────────┐  │
  User JWT ──►  Agent ──► │  │  Built-in STS          │  │
                          │  │  - Subject Validator    │  │
                          │  │  - Actor Validator      │  │
                          │  │  - API Validator        │  │
                          │  └────────────────────────┘  │
                          └──────────┬───────────────────┘
                                     │ OBO JWT
                                     ▼
                             Downstream Service
                            (MCP / LLM / HTTP)
```

### Token Exchange Request (RFC 8693)

There are two ways to call the STS, depending on who performs the exchange:

**Gateway-mediated exchange** — the data plane proxy calls the STS automatically (`ExchangeOnly` mode). It sends only the subject token and resource — **no actor token**. This means gateway-mediated exchange always produces **impersonation-style** tokens (no `act` claim):

```
POST /oauth2/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Authorization: Bearer <sts-auth-token>

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<user-jwt>
&subject_token_type=urn:ietf:params:oauth:token-type:jwt
&resource=<upstream-service-name>      # becomes the "aud" claim (e.g., service/default/mcp-backend.default.svc.cluster.local:8080)
```

**Agent-initiated exchange** — the agent calls the STS directly. For **delegation**, it includes both the subject token and actor token. For **impersonation**, it omits the actor token:

```
POST /oauth2/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Authorization: Bearer <api-auth-token>

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<user-jwt>
&subject_token_type=urn:ietf:params:oauth:token-type:jwt
&actor_token=<k8s-sa-token>            # present for delegation, omit for impersonation
&actor_token_type=urn:ietf:params:oauth:token-type:jwt
&resource=<upstream-service-name>      # optional — sets the "aud" claim
```

The proxy auto-sets `resource` to the upstream Kubernetes service name. When an agent calls the STS directly, it can set `resource`, `audience`, and/or `scope` per RFC 8693.

> **Proxy-side actor tokens elsewhere:** the generic `backend.auth.oauthTokenExchange` can send an actor token that it reads from the request, and can require a matching `may_act` (`actorToken.mayAct: Required`). That policy targets an external RFC 8693 token endpoint. Delegation with the Solo STS stays agent-initiated.

---

## Delegation (Dual Identity)

Delegation preserves **both** the user's identity and the agent's identity in the OBO token. The downstream service can enforce policies that reference either or both principals.

### Requirements

1. The **subject token** (user JWT from IdP) must contain a `may_act` claim authorizing the specific agent
2. The **actor token** (K8s service account JWT) must be provided in the exchange request
3. The STS checks that the actor token's `sub` equals `may_act.sub` in the subject token

### Flow

```
User ──► Agent ──► AGW STS ──► Downstream
         │         │
         │         ├─ Validate subject token (JWKS)
         │         ├─ Validate actor token (k8s validator)
         │         ├─ Cross-validate: actor matches may_act
         │         └─ Issue OBO JWT with sub + act
         │
         └─ K8s SA token (actor identity)
```

### OBO Token Claims (Delegation)

```json
{
  "iss": "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777",
  "sub": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "act": {
    "sub": "system:serviceaccount:agentgateway-system:my-agent",
    "iss": "https://kubernetes.default.svc.cluster.local"
  },
  "aud": "service/default/mcp-backend.default.svc.cluster.local:8080",
  "scope": "openid profile email",
  "exp": 1712275200,
  "iat": 1712188800
}
```

**Key claims:**

| Claim | Source | Description |
|---|---|---|
| `iss` | STS config | The STS issuer — downstream services trust this issuer, not the original IdP |
| `sub` | Subject token | The user's identity, copied from the original IdP JWT |
| `act` | Actor token | Nested object with the agent's `sub` and `iss` from its K8s SA token |
| `aud` | Exchange request | The target service — set from `resource` parameter (auto-populated by proxy to upstream service name) |
| `scope` | Subject token | Scopes from the original user JWT, or the narrower set the request asks for |
| `exp` | STS config | At most `tokenExchange.tokenExpiration` (default `1h`), and never later than the subject or actor token |
| `iat` | STS | Timestamp when the STS issued the token |

**Agent chains (nested `act`):** if the subject token is itself a delegation token (it already has `act`), the STS nests the earlier actor under the new one, so the whole chain stays visible:

```json
"act": { "sub": "agent-b", "act": { "sub": "agent-a" } }
```

The outermost `act` is the current actor. A delegation token also keeps the user's `may_act` claim.

### The `may_act` Claim

The `may_act` claim in the user's JWT is the authorization mechanism that prevents arbitrary agents from performing delegation. The STS **rejects** the exchange if the actor doesn't match.

**Structure in the subject token:**

```json
{
  "sub": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "may_act": {
    "sub": "system:serviceaccount:agentgateway-system:my-agent",
    "iss": "https://kubernetes.default.svc.cluster.local"
  },
  ...
}
```

<details>
<summary><strong>How to add <code>may_act</code> to your IdP tokens (Keycloak example)</strong></summary>

In Keycloak, use a `hardcoded-claim` protocol mapper. First, extract the agent's K8s SA token identity:

```bash
# Get the actor's sub and iss from its K8s SA token
ACTOR_TOKEN=$(kubectl create token my-agent -n agentgateway-system --duration=3600s)
MAY_ACT_SUB=$(echo "$ACTOR_TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null | jq -r '.sub')
MAY_ACT_ISS=$(echo "$ACTOR_TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null | jq -r '.iss')

# Build the may_act JSON
MAY_ACT_JSON=$(jq -nc --arg sub "$MAY_ACT_SUB" --arg iss "$MAY_ACT_ISS" \
  '{sub: $sub, iss: $iss}')
```

Then create the mapper in Keycloak (via API or admin console):

```json
{
  "name": "may-act",
  "protocol": "openid-connect",
  "protocolMapper": "oidc-hardcoded-claim-mapper",
  "config": {
    "claim.name": "may_act",
    "claim.value": "{\"sub\":\"system:serviceaccount:agentgateway-system:my-agent\",\"iss\":\"https://kubernetes.default.svc.cluster.local\"}",
    "jsonType.label": "JSON",
    "access.token.claim": "true",
    "id.token.claim": "false"
  }
}
```

</details>

<details>
<summary><strong>Validation Flow (Delegation) — detailed diagram</strong></summary>

```
Subject Token                          Actor Token
     │                                      │
     ▼                                      ▼
┌─────────────────┐                ┌─────────────────┐
│ Subject         │                │ Actor            │
│ Validator       │                │ Validator        │
│ (remote/JWKS)   │                │ (k8s)            │
│                 │                │                  │
│ ✓ Signature     │                │ ✓ SA token (*)   │
│ ✓ Issuer        │                │ ✓ SA exists      │
│ ✓ Expiration    │                │ ✓ Extract sub/iss│
│ ✓ Extract sub   │                └────────┬─────────┘
│ ✓ Extract       │                         │
│   may_act       │                         │
└────────┬────────┘                         │
         │                                  │
         └──────────┬───────────────────────┘
                    │
                    ▼
          ┌─────────────────┐
          │ Cross-validate: │
          │ actor.sub ==    │
          │ may_act.sub     │
          └────────┬────────┘
                   │ ✓ Match
                   ▼
          ┌─────────────────┐
          │ Issue OBO JWT   │
          │ sub + act       │
          └─────────────────┘
```

(*) With `actorValidators[].k8sConfig.audiences` set (2026.11.1), the STS also runs a Kubernetes TokenReview: the token must carry one of those audiences and its service account must still exist.

</details>

---

## Impersonation (Token Swap)

Impersonation replaces the IdP token with an STS-signed token containing **only the user's identity**. The agent is transparent — downstream services see only the user. No `may_act` claim is required.

### Flow

```
User ──► Agent ──► AGW STS ──► Downstream
                   │
                   ├─ Validate subject token (JWKS)
                   └─ Issue OBO JWT with sub only (no act)
```

### OBO Token Claims (Impersonation)

```json
{
  "iss": "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777",
  "sub": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "aud": "service/default/mcp-backend.default.svc.cluster.local:8080",
  "scope": "openid profile email",
  "exp": 1712275200,
  "iat": 1712188800
}
```

**No `act` claim.** The STS simply re-signs the user's identity under its own issuer. This is useful when:

- Downstream services don't need to know which agent made the call
- You want to unify trust domains (downstream trusts AGW STS, not the original IdP)
- Your IdP tokens contain claims that shouldn't leak to downstream services

### When to Use Each Mode

| Scenario | Mode |
|---|---|
| Audit trail must show which agent acted | **Delegation** |
| Policy decisions depend on agent identity (e.g., "Agent X can read but not write") | **Delegation** |
| Agent is transparent — downstream only cares about the user | **Impersonation** |
| Replace IdP token to avoid leaking IdP-specific claims downstream | **Impersonation** |
| IdP doesn't support custom claims like `may_act` | **Impersonation** |

> **Try it yourself:** [Module G4](../agentic-platform-demo/modules/G4-token-flow-obo.md) shows gateway-mediated impersonation end to end. Its `workiq_whoami` tool reports the caller and that the token came from the gateway's token service, not the IdP.

---

## Gateway-Mediated vs Agent-Initiated Exchange

The STS itself is **backend-agnostic** — it generates the same JWT regardless of whether the downstream is an MCP server, LLM provider, or HTTP API. The real question is **who calls the STS**, and that depends on whether you need delegation:

| Scenario | Who calls the STS | Your agent changes |
|---|---|---|
| Downstream only needs user identity, zero code changes | Data plane proxy (automatic) | None — configure `ExchangeOnly` on the policy |
| Need delegation (`act` claim) for audit trails or per-agent policies | Agent calls STS directly | Agent must be initialized with STS `well_known_uri` |
| Need agent control over exchange (custom scopes, audience) without delegation | Agent calls STS directly (omit actor token) | Agent must be initialized with STS `well_known_uri` |

### Gateway-Mediated Exchange (ExchangeOnly)

The simplest path. The **proxy** automatically exchanges the client's JWT at the STS before forwarding to the backend — your agent sends the user's IdP JWT and the proxy swaps it for an OBO token transparently. No agent code changes required.

**This works for both MCP and non-MCP backends** (LLM, HTTP, A2A). The only limitation is that the proxy does not send an `actor_token`, so the resulting OBO JWT is always **impersonation-style** (no `act` claim).

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: obo-policy
  namespace: agentgateway-system
spec:
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: mcp          # works the same for non-MCP routes
  backend:
    tokenExchange:
      mode: ExchangeOnly    # ElicitationOnly and the no-mode default are for deprecated elicitation
```

The proxy is **auto-configured** with the STS connection via `EnterpriseAgentgatewayParameters`:

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayParameters
metadata:
  name: agw-params
  namespace: agentgateway-system
spec:
  env:
  - name: STS_URI
    value: http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/oauth2/token
  - name: STS_AUTH_TOKEN
    value: /var/run/secrets/xds-tokens/xds-token
```

The Gateway references this via `infrastructure.parametersRef`, and the control plane injects the env vars into the proxy pod automatically:
- **`STS_URI`** — the STS `/oauth2/token` endpoint URL
- **`STS_AUTH_TOKEN`** — path to a token file the proxy uses to authenticate its own calls to the STS (validated by the API Validator). Falls back to `/var/run/secrets/sts-tokens/sts-token` if the file exists, otherwise disabled.

**If the gateway also validates the inbound token** (recommended), keep the token for the exchange with `preserveToken: true`. This is the pattern module G4 runs:

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: mcp-jwt
  namespace: agentgateway-system
spec:
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: mcp
  traffic:
    jwtAuthentication:
      mode: Strict
      preserveToken: true            # keep the IdP token so the exchange can read it
      providers:
      - issuer: "https://keycloak.example.com/realms/my-realm"   # the IdP, not the STS
        audiences: [agentgateway]
        jwks:
          remote:
            backendRef: { name: keycloak, namespace: keycloak, port: 8080 }
            jwksPath: /realms/my-realm/protocol/openid-connect/certs
```

The same works for MCP and non-MCP routes.

**Key behavior:**
- The downstream never sees the original IdP token. It receives only the STS-signed OBO JWT, and validates it against the STS issuer and its JWKS (`/.well-known/jwks.json` on port 7777).
- CEL rules at the gateway (`backend.mcp.authorization`) see the inbound token's claims as `jwt.*`, such as `jwt.groups`.

### Agent-Initiated Exchange

The agent calls the STS directly instead of relying on the proxy. This is required for **delegation** (to get both `sub` and `act` claims), but also supports **impersonation** when the agent needs control over the exchange (custom scopes, audience) without needing an `act` claim.

- **Delegation:** Include `actor_token` (K8s SA JWT) → OBO token has `sub` + `act`. Requires `may_act` in the user's JWT.
- **Impersonation:** Omit `actor_token` → OBO token has `sub` only. Same result as gateway-mediated, but agent controls the exchange parameters.

This works for **any backend type** (MCP, LLM, HTTP, A2A).

#### How the Agent Discovers the STS

The agent discovers the STS token endpoint via **OAuth Authorization Server Metadata** ([RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414)). The AGW STS exposes a well-known endpoint at:

```
http://enterprise-agentgateway.<namespace>.svc.cluster.local:7777/.well-known/oauth-authorization-server
```

<details>
<summary><strong>Example response</strong> (from a live AGW STS)</summary>

```json
{
  "grant_types_supported": [
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ],
  "issuer": "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777",
  "subject_types_supported": [
    "public"
  ],
  "token_endpoint": "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/oauth2/token",
  "token_endpoint_auth_methods_supported": [
    "none"
  ],
  "token_expiration": 86400,
  "token_types_supported": [
    "urn:ietf:params:oauth:token-type:jwt"
  ]
}
```

The SDK reads `token_endpoint` from this response to know where to send exchange requests. Note the token endpoint path is `/oauth2/token` (not `/token`). The `token_endpoint` value omits the scheme — the SDK automatically prepends it from the `well_known_uri`.

</details>

The STS also exposes its **JWKS** (public signing keys) at `/.well-known/jwks.json` — downstream services use this to validate OBO token signatures.

The `agentsts-adk` SDK ([PyPI](https://pypi.org/project/agentsts-adk/)) wraps this discovery. You pass the `well_known_uri` at initialization, and the SDK fetches the `token_endpoint` automatically:

```python
from agentsts.adk import ADKSTSIntegration, ADKTokenPropagationPlugin

# Initialize with the STS well-known URI
sts = ADKSTSIntegration(
    well_known_uri="http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/.well-known/oauth-authorization-server",
    # Actor token: defaults to /var/run/secrets/kubernetes.io/serviceaccount/token (auto-mounted by K8s)
    # Or override with a custom path:
    # service_account_token_path="/path/to/custom/token",
    # Or provide a dynamic fetch callback:
    # fetch_actor_token=lambda: get_fresh_token(),
)

# Use as a Google ADK plugin — automatically exchanges tokens before MCP tool calls
plugin = ADKTokenPropagationPlugin(sts_integration=sts)
plugin.add_to_agent(my_agent)
```

**How the SDK handles tokens:**

| Token | Source | Details |
|---|---|---|
| **Subject token** (user JWT) | `session.state["headers"]["Authorization"]` | Extracted automatically from the ADK session's request headers. Custom source via `get_subject_token` callback. |
| **Actor token** (agent identity) | K8s SA token file | Defaults to `/var/run/secrets/kubernetes.io/serviceaccount/token` (auto-mounted by K8s in every pod). Override via `service_account_token_path` or `fetch_actor_token` callback for dynamic fetching. |

The plugin hooks into Google ADK's `before_run_callback` — before each agent run, it extracts the user's JWT from the session, exchanges it at the STS (with the actor token for delegation), caches the OBO token, and injects it as an `Authorization: Bearer` header on outbound MCP tool calls. Token caching respects JWT `exp` claims with a 5-second buffer.

**Without the SDK**, you can call the STS directly via HTTP. Fetch `/.well-known/oauth-authorization-server` to discover the `token_endpoint`, or call `/oauth2/token` directly if you already know the STS address. The STS is reachable within the cluster via K8s DNS at `enterprise-agentgateway.<namespace>.svc.cluster.local:7777`.

### Comparison

| Aspect | Gateway-Mediated (`ExchangeOnly`) | Agent-Initiated |
|---|---|---|
| Who calls the STS? | Data plane proxy (automatic) | Agent application (explicit) |
| Agent code changes? | **None** — transparent to the agent | Must initialize SDK with `well_known_uri` or call STS `/oauth2/token` directly |
| Backend type | MCP or non-MCP | Any (MCP, LLM, HTTP, A2A) |
| Delegation (`act` claim)? | **No** — always impersonation (proxy never sends actor token) | **Optional** — include actor token for delegation, omit for impersonation |
| STS discovery | Auto-configured via `EnterpriseAgentgatewayParameters` | SDK fetches `/.well-known/oauth-authorization-server` → `token_endpoint` |
| When to use | Downstream only needs user identity; zero agent code changes | Agent needs control over exchange (delegation for audit trails, or impersonation with custom scopes/audience) |

> **Try it yourself:** [Module G4](../agentic-platform-demo/modules/G4-token-flow-obo.md) runs gateway-mediated exchange with no agent code changes. Agent-initiated delegation gets its own module (G9), coming.

---

## Audience, Scopes, and Claim Generation

### How `aud` (Audience) Is Set

The `aud` claim in the OBO token identifies the intended recipient of the token — the downstream service that should accept it. It is derived from the `resource` parameter in the token exchange request.

**Gateway-mediated exchange:** When the data plane proxy performs the exchange (`ExchangeOnly` mode), it automatically sets `resource` to the **upstream service name** from the route configuration. This is the Kubernetes service DNS name in the format:

```
service/default/mcp-backend.default.svc.cluster.local:8080
```

The STS uses this value as the `aud` claim in the OBO token. This means the OBO token is scoped to a specific backend — a token issued for `mcp-backend` cannot be replayed against `other-backend`.

**Agent-initiated exchange:** When an agent calls the STS directly, it can set `resource` (or `audience` per RFC 8693) to whatever value is appropriate for the target service. The RFC distinguishes between the two:
- `resource` — A URI identifying the target service (becomes `aud`)
- `audience` — The logical name of the target service (also becomes `aud`)

In practice, AGW's built-in STS treats `resource` as the primary parameter for setting `aud`.

**Audience validation downstream:** When a downstream service validates the OBO token, it should check that the `aud` claim matches its own identity. When the gateway itself validates an STS-signed token (the agent-initiated case), set the `audiences` list on the JWT provider:

```yaml
traffic:
  jwtAuthentication:
    mode: Strict
    providers:
    - issuer: "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777"
      audiences:
      - "service/default/mcp-backend.default.svc.cluster.local:8080"
      - "http://localhost:8888/mcp"    # alternative audience for local dev
      jwks:
        remote:
          backendRef: { name: enterprise-agentgateway, namespace: agentgateway-system, port: 7777 }
          jwksPath: /.well-known/jwks.json
```

If the `aud` claim in the OBO token doesn't match any configured audience, the request is rejected.

### How Scopes Are Handled (Token Downscoping)

The STS handles scopes according to RFC 8693 Section 2.1 — it can **preserve** or **narrow** the scopes from the original subject token, but never **expand** them. By default (no `scope` parameter), scopes are preserved as-is.

<details>
<summary><strong>Downscoping details and examples</strong></summary>

#### Default Behavior (No `scope` Parameter)

When no `scope` parameter is included in the exchange request (this is the default for gateway-mediated exchanges), the STS preserves the original scopes from the subject token:

```
Subject Token (from IdP)           OBO Token (from STS)
─────────────────────────          ─────────────────────
scope: "openid profile             scope: "openid profile
        email read write"                   email read write"
```

#### Downscoping (With `scope` Parameter)

When the exchange request includes a `scope` parameter, the STS issues only the requested scopes, and only if the subject token holds every one of them (2026.11.0 and later; earlier releases ignored the requested scope). Per RFC 8693:

> The requested scope MUST NOT include any scope not originally granted by the resource owner.

```
Subject Token          Exchange Request         OBO Token
─────────────          ────────────────         ─────────
scope: "openid    +    scope: "openid     ──►   scope: "openid
  profile email          profile"                  profile"
  read write"          (narrower)                (downscoped)
```

If the request asks for a scope not present in the original token, the STS returns `400` with `invalid_scope`. A subject token with no `scope` claim at all (an Entra token has `scp`, not `scope`) is not checked in 2026.11.1. See [Scope and lifetime of issued tokens](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/about/#scope-lifetime).

#### Why Downscope?

Downscoping follows the **principle of least privilege**:

| Scenario | Downscoped Scope | Why |
|---|---|---|
| Agent only needs to read data | `scope: "read"` (drop `write`) | Prevent unintended mutations |
| MCP tool only needs profile info | `scope: "openid profile"` (drop `email`) | Minimize data exposure |
| LLM backend doesn't need identity | `scope: ""` (empty) | Token is just for auth, not claims |

#### Scope in MCP vs Non-MCP

The scope handling is identical regardless of backend type. However, in practice:

- **MCP backends** — Scopes are less commonly used because MCP tool access is typically controlled by CEL-based RBAC (referencing `sub`, `act`, `groups` claims) rather than OAuth scopes
- **Non-MCP backends** — Scopes are more relevant because traditional APIs (REST, GraphQL) often use scope-based authorization (e.g., `read:users`, `write:orders`)

</details>

### Claim Generation Summary

| Claim | Delegation | Impersonation | Source |
|---|---|---|---|
| `iss` | STS issuer | STS issuer | `tokenExchange.issuer` Helm value |
| `sub` | User's `sub` | User's `sub` | Copied from subject token |
| `act` | `{sub, iss}` of agent | **Not present** | Extracted from actor token |
| `aud` | Target resource | Target resource | `resource` parameter in exchange request (auto-set by proxy to upstream service name) |
| `scope` | Preserved or downscoped | Preserved or downscoped | From subject token; narrowed if `scope` parameter is in exchange request |
| `exp` | Capped TTL | Capped TTL | At most `tokenExchange.tokenExpiration` (default `1h`), never later than the subject or actor token |
| `iat` | Current time | Current time | Set by STS at issuance |

### Claims NOT Copied

The STS does **not** blindly copy all claims from the subject token. Extra subject claims pass only if they are on the STS allowlist (`allowedSubjectClaims`; empty by default). IdP-specific claims like `azp` (authorized party), `realm_access`, `resource_access`, `session_state`, `nonce`, `auth_time`, `acr`, and custom IdP claims are **not** carried over to the OBO token.

The OBO token is a **clean JWT from the STS trust domain** with only the standard claims listed above. This is by design:

- **Security:** Prevents leaking internal IdP structure to downstream services
- **Trust boundary:** The OBO token represents a new trust assertion from the STS, not a forwarded copy of the IdP token
- **Simplicity:** Downstream services only need to trust the STS issuer and validate a small, well-defined set of claims

---

## STS Configuration

### Three STS Validators

| Validator | Purpose | Common Type | What It Validates |
|---|---|---|---|
| **Subject** | Validates the user's JWT (the token being exchanged) | `remote` (JWKS) | Signature, issuer, expiration, `may_act` (delegation) |
| **Actor** | Validates the agent's identity token | `k8s` | K8s SA token (TokenReview when `k8sConfig.audiences` is set) |
| **API** | Validates calls to the STS management (elicitation) API, such as from the UI | `remote` or `k8s` | Required even if you don't use elicitation, or the controller doesn't start |

In 2026.11.1 each validator is a **list**, tried in order: `subjectValidators`, `actorValidators`, `apiValidators`. The singular `subjectValidator` style is deprecated.

**Validator types:**

- **`remote`** — Validates JWT signatures against a remote JWKS endpoint (e.g., Keycloak, Auth0, Okta). Requires `remoteConfig.url`.
- **`k8s`** validates Kubernetes service account tokens, the usual actor token. The STS uses the validated identity (`sub`, `iss`) for the `act` claim.
  - Set `k8sConfig.audiences` (2026.11.1) to also run a Kubernetes TokenReview of each actor token. The token must carry one of those audiences, and its service account must still exist.
- **`static`** — Validates against a static JWKS loaded from a file or inline.

### Deployment Examples

Every token exchange deployment requires **three things**: (1) the STS itself (Helm values), (2) the proxy-to-STS connection (Gateway + Parameters), and (3) the per-route policy (EnterpriseAgentgatewayPolicy). Below are complete, copy-pasteable examples for each scenario.

#### Summary: What to deploy for each scenario

| Scenario | Result | Helm `tokenExchange` | `EnterpriseAgentgatewayParameters` | `EnterpriseAgentgatewayPolicy` |
|---|---|---|---|---|
| [**Built-in STS + gateway-mediated**](#example-1-built-in-sts--gateway-mediated-exchange-impersonation) | Impersonation (always) | `enabled: true` + validators | `STS_URI` + `STS_AUTH_TOKEN` on the Gateway's `parametersRef` | `backend.tokenExchange.mode: ExchangeOnly` (+ JWT auth with `preserveToken: true`) |
| [**Built-in STS + agent-initiated**](#example-2-built-in-sts--agent-initiated-exchange) | Delegation or impersonation | `enabled: true` + validators | Not needed (agent calls STS directly) | JWT auth on the STS issuer + optional authorization on `jwt.act` (no `tokenExchange`) |
| [**Built-in STS + non-MCP backend**](#example-3-built-in-sts--non-mcp-backend-llm--http-api) | Impersonation (always) | `enabled: true` + validators | `STS_URI` + `STS_AUTH_TOKEN` on the Gateway's `parametersRef` | Same as the first row, on the HTTP route |
| [**External authorization server**](#example-4-external-sts) | Whatever that server issues | Not needed | Not needed | `backend.auth.oauthTokenExchange` (or the `okta` / `google` presets) |
| **Microsoft Entra ID** | Entra OBO token | Not needed | Not needed | `backend.entTokenExchange.entra` (see [Entra](#microsoft-entra-id-azure-ad)) |
| **External STS + agent-initiated** | Depends on external STS | Not needed | Not needed | JWT auth on the external STS issuer (no exchange policy) |
| **Per-user upstream OAuth** (GitHub, Atlassian) | The user's own upstream token | Not the STS: the identity service | Not needed | `entConnector` (see [Connectors](#upstream-oauth-credentials-connectors)) |

**Notes:**
- **Agent-initiated** supports both delegation (include `actor_token` → `act` claim in OBO JWT) and impersonation (omit `actor_token` → no `act` claim). The infrastructure deployment is identical — the difference is in the agent code.
- **External STS + agent-initiated** requires no AGW-specific configuration. The agent calls the external STS directly, and AGW only validates the resulting OBO token on the downstream policy. The external STS controls whether delegation is supported.

---

<details>
<summary><strong><a id="example-1-built-in-sts--gateway-mediated-exchange-impersonation"></a>Example 1: Built-in STS + Gateway-Mediated Exchange (Impersonation)</strong></summary>

The simplest setup. The built-in STS runs on the control plane, and the proxy swaps tokens automatically. No agent code changes needed.

> **Note:** This example shows the token exchange configuration only. Clients still need a way to obtain an IdP JWT, such as [MCP auth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/about/) or [JWT authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/about/). The STS's `subjectValidators` check the IdP JWT during the exchange. A JWT policy at the gateway is optional; if you add one, set `preserveToken: true`. See [How Token Exchange Relates to JWT Auth and MCP Auth](#how-token-exchange-relates-to-jwt-auth-and-mcp-auth).

**Step 1 — Enable the built-in STS (Helm values):**

```yaml
# values.yaml for enterprise-agentgateway Helm chart
tokenExchange:
  enabled: true
  issuer: "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777"
  tokenExpiration: 1h                    # maximum lifetime; never outlives the subject token

  subjectValidators:                     # Validate the user's IdP JWT
  - validatorType: remote
    remoteConfig:
      url: "http://keycloak.keycloak.svc.cluster.local:8080/realms/my-realm/protocol/openid-connect/certs"

  actorValidators:                       # Validate agent K8s SA tokens (delegation only)
  - validatorType: k8s
    k8sConfig:
      audiences: [agentgateway-sts]      # optional (2026.11.1): TokenReview each actor token

  apiValidators:                         # Required; validates calls to the STS management API
  - validatorType: k8s
```

**Step 2 — Tell the proxy where the STS is (Gateway + Parameters):**

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayParameters
metadata:
  name: agw-params
  namespace: default
spec:
  env:
  - name: STS_URI
    value: http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/oauth2/token
  - name: STS_AUTH_TOKEN
    value: /var/run/secrets/xds-tokens/xds-token    # proxy's own auth token file
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: my-gateway
  namespace: default
spec:
  gatewayClassName: enterprise-agentgateway
  infrastructure:
    parametersRef:                                   # Links to the Parameters above
      group: enterpriseagentgateway.solo.io
      kind: EnterpriseAgentgatewayParameters
      name: agw-params
  listeners:
  - name: http
    port: 80
    protocol: HTTP
    allowedRoutes:
      namespaces:
        from: All
```

The controller reads `EnterpriseAgentgatewayParameters` (referenced by `infrastructure.parametersRef` on the Gateway) and injects `STS_URI` and `STS_AUTH_TOKEN` as env vars into the proxy pod it spawns.

**Step 3 — Route traffic to the MCP backend:**

```yaml
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayBackend
metadata:
  name: mcp-backend
  namespace: default
spec:
  mcp:
    targets:
    - name: my-mcp-server
      static:
        host: mcp-server.default.svc.cluster.local
        path: /mcp
        port: 80
        protocol: StreamableHTTP
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: mcp-route
  namespace: default
spec:
  parentRefs:
  - name: my-gateway
    namespace: default
  rules:
  - matches:
    - path:
        type: PathPrefix
        value: /mcp
    backendRefs:
    - group: agentgateway.dev
      kind: AgentgatewayBackend
      name: mcp-backend
```

**Step 4 (optional) - Validate the inbound IdP token at the gateway:**

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: mcp-jwt
  namespace: default
spec:
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: mcp-route
  traffic:
    jwtAuthentication:
      mode: Strict
      preserveToken: true                            # the exchange needs the token
      providers:
      - issuer: "http://keycloak.keycloak.svc.cluster.local:8080/realms/my-realm"
        jwks:
          remote:
            backendRef: { name: keycloak, namespace: keycloak, port: 8080 }
            jwksPath: /realms/my-realm/protocol/openid-connect/certs
```

**Step 5 - Enable token exchange on the backend:**

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: mcp-obo-policy
  namespace: default
spec:
  targetRefs:
  - group: agentgateway.dev
    kind: AgentgatewayBackend
    name: mcp-backend
  backend:
    tokenExchange:
      mode: ExchangeOnly                             # Gateway-mediated (impersonation)
```

The MCP server then validates the OBO token itself: issuer `enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777`, JWKS at `/.well-known/jwks.json` on port 7777.

**What happens at runtime:**
1. The client sends a request with the IdP JWT. The gateway validates it and keeps it (`preserveToken: true`).
2. The proxy calls the built-in STS at `STS_URI` with `subject_token` and `resource` (no `actor_token`).
3. The STS validates the IdP JWT (subject validators) and issues an OBO JWT with `sub` only.
4. The proxy replaces the Authorization header with the OBO JWT.
5. The MCP server validates the OBO JWT against the STS issuer and JWKS.

</details>

---

<details>
<summary><strong><a id="example-2-built-in-sts--agent-initiated-exchange"></a>Example 2: Built-in STS + Agent-Initiated Exchange</strong></summary>

Same STS, but the agent calls it directly. This supports **both** delegation and impersonation — the difference is whether the agent includes its K8s SA token as the `actor_token`:

- **With `actor_token`** → delegation: OBO JWT has `sub` (user) + `act` (agent). Requires `may_act` claim in the user's IdP JWT.
- **Without `actor_token`** → impersonation: OBO JWT has `sub` (user) only. Useful when the agent wants control over exchange (custom scopes, audience) without needing an `act` claim.

Requires the `agentsts-adk` SDK or direct HTTP calls.

> **Note:** This example shows the token exchange configuration only. Clients still need a way to obtain an IdP JWT, such as [MCP auth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/about/) or [JWT authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/about/). The agent receives the user's JWT and exchanges it directly with the STS. See [How Token Exchange Relates to JWT Auth and MCP Auth](#how-token-exchange-relates-to-jwt-auth-and-mcp-auth).

**Step 1 — Enable the built-in STS (Helm values):**

```yaml
# values.yaml for enterprise-agentgateway Helm chart
tokenExchange:
  enabled: true
  issuer: "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777"
  tokenExpiration: 1h                    # maximum lifetime; never outlives the subject token

  subjectValidators:                     # Validate the user's IdP JWT
  - validatorType: remote
    remoteConfig:
      url: "http://keycloak.keycloak.svc.cluster.local:8080/realms/my-realm/protocol/openid-connect/certs"

  actorValidators:                       # Validate agent K8s SA tokens (delegation only)
  - validatorType: k8s
    k8sConfig:
      audiences: [agentgateway-sts]      # optional (2026.11.1): TokenReview each actor token

  apiValidators:                         # Required; validates calls to the STS management API
  - validatorType: k8s
```

**Step 2 — No `EnterpriseAgentgatewayParameters` needed.** The agent calls the STS directly — it doesn't go through the proxy for the exchange. The agent discovers the STS via the well-known endpoint.

**Step 3a — Agent code for delegation (Python with `agentsts-adk`):**

```python
from agentsts.adk import ADKSTSIntegration, ADKTokenPropagationPlugin

sts = ADKSTSIntegration(
    well_known_uri="http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/.well-known/oauth-authorization-server",
    # Actor token auto-read from /var/run/secrets/kubernetes.io/serviceaccount/token
)

plugin = ADKTokenPropagationPlugin(sts_integration=sts)
plugin.add_to_agent(my_agent)
```

**Step 3b — Agent code for impersonation (omit actor token):**

```python
sts = ADKSTSIntegration(
    well_known_uri="http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/.well-known/oauth-authorization-server",
    fetch_actor_token=lambda: None,    # No actor token → impersonation
)
```

Or via direct HTTP (no SDK):

```bash
curl -X POST http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/oauth2/token \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "subject_token=<user-jwt>" \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:jwt"
  # No actor_token parameter → impersonation
```

**Step 4 - Gateway policy:** the agent now sends an STS-signed token, so the gateway validates that issuer.

For **delegation**, also check the agent in `act`:

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: mcp-sts-jwt
  namespace: default
spec:
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: mcp-route
  traffic:
    jwtAuthentication:
      mode: Strict
      providers:
      - issuer: "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777"
        jwks:
          remote:
            backendRef: { name: enterprise-agentgateway, namespace: agentgateway-system, port: 7777 }
            jwksPath: /.well-known/jwks.json
---
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: mcp-delegation-authz
  namespace: default
spec:
  targetRefs:
  - group: agentgateway.dev
    kind: AgentgatewayBackend
    name: mcp-backend
  backend:
    mcp:
      authorization:                               # per-agent tool access
        action: Allow
        policy:
          matchExpressions:
          - "mcp.tool.name != 'query_database'"
          - "mcp.tool.name == 'query_database' && has(jwt.act) && jwt.act.sub == 'system:serviceaccount:default:chat-agent'"
```

For **impersonation** (agent omits the actor token), use only the first policy: there is no agent identity to check.

**Note:** No `tokenExchange` is set on either policy: the proxy does not exchange. The agent does it and sends the OBO JWT in the request. Do not add a `tokenExchange` policy to this backend either; the proxy would exchange the delegation token again and drop `act`.

</details>

---

<details>
<summary><strong><a id="example-3-built-in-sts--non-mcp-backend-llm--http-api"></a>Example 3: Built-in STS + Non-MCP Backend (LLM / HTTP API)</strong></summary>

Token exchange works the same for non-MCP backends: the same policies, attached to an HTTP route.

> **Note:** This example shows the token exchange configuration only. Clients still need a way to obtain an IdP JWT, such as [MCP auth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/about/) or [JWT authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/about/). The STS's `subjectValidators` check the IdP JWT during the exchange. A JWT policy at the gateway is optional; if you add one, set `preserveToken: true`. See [How Token Exchange Relates to JWT Auth and MCP Auth](#how-token-exchange-relates-to-jwt-auth-and-mcp-auth).

**Step 1 — Enable the built-in STS (Helm values):**

```yaml
# values.yaml for enterprise-agentgateway Helm chart
tokenExchange:
  enabled: true
  issuer: "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777"
  tokenExpiration: 1h

  subjectValidators:
  - validatorType: remote
    remoteConfig:
      url: "http://keycloak.keycloak.svc.cluster.local:8080/realms/my-realm/protocol/openid-connect/certs"

  apiValidators:
  - validatorType: k8s
```

**Step 2 — Tell the proxy where the STS is (Gateway + Parameters):**

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayParameters
metadata:
  name: agw-params
  namespace: default
spec:
  env:
  - name: STS_URI
    value: http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/oauth2/token
  - name: STS_AUTH_TOKEN
    value: /var/run/secrets/xds-tokens/xds-token
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: my-gateway
  namespace: default
spec:
  gatewayClassName: enterprise-agentgateway
  infrastructure:
    parametersRef:
      group: enterpriseagentgateway.solo.io
      kind: EnterpriseAgentgatewayParameters
      name: agw-params
  listeners:
  - name: http
    port: 80
    protocol: HTTP
    allowedRoutes:
      namespaces:
        from: All
```

**Step 3 — Route to a non-MCP backend:**

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: api-route
  namespace: default
spec:
  parentRefs:
  - name: my-gateway
  rules:
  - matches:
    - path:
        type: PathPrefix
        value: /api
    backendRefs:
    - name: my-api-service
      port: 8080
```

**Step 4 - Policy: validate the inbound IdP token, then exchange:**

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: api-obo-policy
  namespace: default
spec:
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: api-route
  traffic:
    jwtAuthentication:                               # Validates the inbound IdP token
      mode: Strict
      preserveToken: true
      providers:
      - issuer: "http://keycloak.keycloak.svc.cluster.local:8080/realms/my-realm"
        jwks:
          remote:
            backendRef: { name: keycloak, namespace: keycloak, port: 8080 }
            jwksPath: /realms/my-realm/protocol/openid-connect/certs
  backend:
    tokenExchange:
      mode: ExchangeOnly
```

The API behind `my-api-service` validates the OBO token against the STS issuer and JWKS.

</details>

---

<details>
<summary><strong><a id="example-4-external-sts"></a>Example 4: External Authorization Server (RFC 8693)</strong></summary>

Instead of the built-in STS, the proxy exchanges the token at your own authorization server (Keycloak, Okta, PingFederate, a corporate STS). In 2026.11.1 this runs **in the proxy** with `backend.auth.oauthTokenExchange`. No STS, no `STS_URI`, no Helm `tokenExchange` settings.

- **Presets:** `backend.entTokenExchange.okta` and `.google` fill in provider details. Entra has its own preset (see [Entra](#microsoft-entra-id-azure-ad)).
- **Grants:** RFC 8693 token exchange (default) or the RFC 7523 JWT bearer grant (`grantType: JwtBearer`).
- **Actor token (optional):** `actorToken.source` reads one from the request; `actorToken.mayAct: Required` checks the subject's `may_act` first.

Example shape (not run in the lab; check field names against the [standard token exchange docs](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/standard/)):

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: mcp-external-exchange
  namespace: default
spec:
  targetRefs:
  - group: agentgateway.dev
    kind: AgentgatewayBackend
    name: mcp-backend
  backend:
    auth:
      oauthTokenExchange:
        url: https://idp.example.com/oauth2/token     # or backendRef + path
        audiences: ["api://mcp-backend"]
        scopes: ["mcp:read"]
        clientAuth:
          clientId: agentgateway-exchange
          secretRef: { name: exchange-client, key: client_secret }
```

If the gateway also validates the inbound token, set `preserveToken: true` on that JWT policy.

**What the downstream receives** is whatever the server issues:
- **JWT:** the downstream (or a second gateway policy) validates it against that server's issuer and JWKS.
- **Opaque token:** the gateway can't validate it with JWKS. The MCP server must introspect it. See [Option B in the FAQ](#faq-why-jwts-and-not-opaque-tokens).

</details>

---

### Upstream OAuth Credentials: Connectors

Token exchange changes **which issuer** signs the user's token. Some upstreams (GitHub, Atlassian, Google) only accept **their own** tokens, issued to that user. That is a different problem: the user must authorize the upstream once, and the gateway must keep that credential.

In 2026.11.1 this is **connectors**. They replace the interactive elicitation flow (`tokenExchange.elicitation`, `entElicitation.interactive`, and the old "elicitation + exchange" example in this guide), which is deprecated.

- **Declare:** `entConnector` on an `EnterpriseAgentgatewayBackend`, on one MCP target, or on a policy. It names the provider's OAuth endpoints, your OAuth app and the scopes.
- **Connect:** each user connects each target on the UI's **Connectors** page, or from a link the gateway returns when an agent calls a target the user has not connected.
- **On demand:** clients that declare `elicitation.url` get a URL-mode `elicitation/create`; others get an error or tool result with the link.
- **Store:** the identity service keeps the credential in its own PostgreSQL database, per user and per target. The agent and MCP client never see it.
- **Per target:** one grant covers one MCP target, so a virtual MCP backend can use a different provider per target.
- **Brokered elicitation** (`entElicitation.brokered`, the MCP-client-driven flow through the gateway's OAuth issuer) is still supported.

See [About connectors](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/about/), [Add a connector to a backend](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/configure/) and [Set up the identity service](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/identity-service/setup/).

---

## Downstream Policy Enforcement

### CEL Authorization with OBO Claims

Gateway rules use `backend.mcp.authorization`, with CEL over `jwt.*` (the token the gateway validated) and `mcp.tool.*`. With `action: Allow`, any call no rule matches is denied, and hidden tools drop out of `tools/list`.

- **Gateway-mediated:** CEL sees the inbound IdP token, so `jwt.groups` and other IdP claims work. Module G4's front door uses this.
- **Agent-initiated:** CEL sees the STS token, so `jwt.act` is there (delegation), but IdP claims are there only if the STS allowlists them.

**Delegation: policy on both user and agent:**

```yaml
# Only agent "data-fetcher" may call "query_database"
spec:
  backend:
    mcp:
      authorization:
        action: Allow
        policy:
          matchExpressions:
          - "mcp.tool.name != 'query_database'"
          - "mcp.tool.name == 'query_database' && has(jwt.act) && jwt.act.sub == 'system:serviceaccount:agentgateway-system:data-fetcher'"
```

**Gateway-mediated: policy on user groups:**

```yaml
# Only admins may call "admin_tool"
spec:
  backend:
    mcp:
      authorization:
        action: Allow
        policy:
          matchExpressions:
          - "mcp.tool.name != 'admin_tool'"
          - "mcp.tool.name == 'admin_tool' && 'admin' in jwt.groups"
```

A downstream service that you own can apply the same checks to the OBO token's `sub` and `act` itself.

### Audit Trail

With delegation, audit logs capture the full call chain:

```
User "alice" (sub: f47ac10b-...)
  → via Agent "data-fetcher" (act.sub: system:serviceaccount:...:data-fetcher)
  → called MCP tool "query_database"
```

With impersonation, only the user identity is visible:

```
User "alice" (sub: f47ac10b-...)
  → called MCP tool "query_database"
```

---

## End-to-End Walkthrough

Now that you understand the building blocks, here's a concrete scenario showing how they fit together. Alice uses a chat agent that calls an MCP tool to query a customer database.

### Scenario: Gateway-Mediated (Impersonation)

Alice's agent routes through Agent Gateway. The gateway handles everything — Alice's agent doesn't know the STS exists.

```mermaid
sequenceDiagram
    participant U as User (Alice)
    participant A as Agent
    participant P as AGW Proxy
    participant S as AGW Built-in STS
    participant IdP as OIDC Provider<br/>(Keycloak)
    participant M as MCP Server

    Note over U,IdP: Phase 1: User Authentication
    U->>IdP: Login (Authorization Code Flow)
    IdP-->>U: JWT (sub=alice, scope=openid profile,<br/>realm_access, session_state)

    Note over U,M: Phase 2: Request + Gateway-Mediated Exchange
    U->>A: Request with JWT
    A->>P: Authorization: Bearer <alice's JWT>
    Note right of P: Reads STS_URI + STS_AUTH_TOKEN<br/>from env (injected by<br/>EnterpriseAgentgatewayParameters)
    P->>S: POST /oauth2/token<br/>subject_token=<alice's JWT><br/>resource=service/default/mcp-backend...<br/>(no actor_token)
    Note right of S: API Validator: verify proxy auth ✓<br/>Subject Validator: fetch IdP JWKS,<br/>verify signature, issuer, exp ✓<br/>Extract sub=alice, scope=openid profile<br/>No actor_token → impersonation mode
    S-->>P: OBO JWT (iss=STS, sub=alice,<br/>aud=mcp-backend, no act claim)

    Note over P,M: Phase 3: Forward to Downstream
    P->>M: Authorization: Bearer <OBO JWT><br/>(original IdP JWT replaced)
    Note right of M: Fetch STS JWKS from /.well-known/jwks.json<br/>Verify signature ✓, iss=STS ✓, aud=self ✓<br/>sub=alice → apply permissions
    M-->>A: Response
    A-->>U: Result
```

<details>
<summary><strong>Step-by-step details</strong></summary>

```
1. Alice logs into the chat app
   → Browser redirects to Keycloak (Authorization Code Flow)
   → Alice authenticates (username/password, SSO, etc.)
   → Keycloak issues a JWT:
     {
       "iss": "https://keycloak.example.com/realms/my-realm",
       "sub": "alice",
       "scope": "openid profile",
       "realm_access": { "roles": ["user"] },   ← IdP-specific (will NOT leak downstream)
       "session_state": "abc123",                ← IdP-specific (will NOT leak downstream)
       "exp": 1712192400
     }

2. Alice's agent sends a request to the MCP server via Agent Gateway
   Authorization: Bearer <alice's-keycloak-jwt>

3. Agent Gateway proxy intercepts the request (ExchangeOnly mode is configured)
   → Proxy reads STS_URI from its environment (injected by EnterpriseAgentgatewayParameters)
   → Proxy reads STS_AUTH_TOKEN from the mounted file (/var/run/secrets/xds-tokens/xds-token)
   → Proxy extracts Alice's JWT from the Authorization header
   → Proxy calls the STS:
     POST http://enterprise-agentgateway:7777/oauth2/token
     Authorization: Bearer <sts-auth-token>         ← proxy's own auth to the STS
     Content-Type: application/x-www-form-urlencoded

     grant_type=urn:ietf:params:oauth:grant-type:token-exchange
     &subject_token=<alice's-keycloak-jwt>
     &subject_token_type=urn:ietf:params:oauth:token-type:jwt
     &resource=service/default/mcp-backend.default.svc.cluster.local:8080
     (no actor_token — gateway-mediated never sends one)

4. STS processes the exchange
   → API Validator: validates the proxy's auth token (remote JWKS or k8s) ✓
   → Subject Validator: fetches Keycloak's JWKS from the configured remote URL
   → Subject Validator: verifies Alice's JWT signature, issuer, expiration ✓
   → Subject Validator: extracts sub="alice", scope="openid profile"
   → No actor_token provided → impersonation mode (no act claim)
   → STS signs a new OBO JWT with its own private key:
     {
       "iss": "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777",
       "sub": "alice",                              ← preserved from Alice's JWT
       "aud": "service/default/mcp-backend.default.svc.cluster.local:8080",
       "scope": "openid profile",                   ← preserved from Alice's JWT
       "exp": 1712192400,                            ← at most tokenExpiration (1h), never after Alice's token
       "iat": 1712188800
     }
     No "act" — the agent is invisible.
     No "realm_access", "session_state" — IdP claims are stripped.

5. Agent Gateway forwards the request to the MCP server
   Authorization: Bearer <sts-signed-obo-jwt>
   (Alice's original Keycloak JWT is replaced — MCP server never sees it)

6. MCP server validates the OBO JWT
   → Fetches STS public keys from /.well-known/jwks.json
   → Verifies signature against STS JWKS ✓
   → Checks iss = STS issuer ✓ (only needs to trust this one issuer)
   → Checks aud = "service/default/mcp-backend..." matches its own identity ✓
   → Reads sub = "alice" → applies Alice's permissions
   → Returns data to Alice's agent
```

**Result:** Alice's identity flows through cleanly, the MCP server trusts one issuer, and no IdP-specific claims leaked. But there's no record of which agent made the call.

</details>

### Scenario: Agent-Initiated (Delegation)

Same setup, but now the organization wants audit trails showing which agent accessed data on behalf of which user. The agent calls the STS directly.

```mermaid
sequenceDiagram
    participant U as User (Alice)
    participant A as Agent Pod<br/>(chat-agent)
    participant S as AGW Built-in STS
    participant K as K8s API Server
    participant IdP as OIDC Provider<br/>(Keycloak)
    participant M as MCP Server

    Note over U,IdP: Phase 1: User Authentication
    U->>IdP: Login (Authorization Code Flow)
    IdP-->>U: JWT (sub=alice, may_act={sub=chat-agent SA})

    Note over A,S: Phase 2: STS Discovery + Token Exchange
    U->>A: Request with JWT
    Note right of A: Read SA token from<br/>/var/run/secrets/kubernetes.io/<br/>serviceaccount/token<br/>(auto-mounted by K8s)
    A->>S: GET /.well-known/oauth-authorization-server
    S-->>A: { token_endpoint: ".../oauth2/token" }
    A->>S: POST /oauth2/token<br/>subject_token=<alice's JWT><br/>actor_token=<K8s SA JWT>

    Note over S,K: Phase 3: STS Validation
    Note right of S: Subject Validator (remote/JWKS):<br/>Fetch IdP JWKS, verify signature ✓<br/>Extract sub=alice, may_act ✓
    S->>K: TokenReview of the SA JWT<br/>(when k8sConfig.audiences is set)
    K-->>S: Authenticated ✓<br/>sub=system:serviceaccount:default:chat-agent<br/>iss=https://kubernetes.default.svc.cluster.local
    Note right of S: Cross-validate:<br/>may_act.sub == actor.sub ✓

    S-->>A: OBO JWT (iss=STS, sub=alice,<br/>act={sub=chat-agent}, aud=mcp-backend)
    Note right of A: SDK caches OBO token<br/>(respects exp with 5s buffer)

    Note over A,M: Phase 4: Forward to Downstream
    A->>M: Authorization: Bearer <OBO JWT>
    Note right of M: Fetch STS JWKS ✓<br/>Verify signature ✓, iss=STS ✓, aud=self ✓<br/>sub=alice → user permissions ✓<br/>act.sub=chat-agent → agent allowed ✓<br/>Audit: alice via chat-agent
    M-->>A: Response
    A-->>U: Result
```

<details>
<summary><strong>Step-by-step details</strong></summary>

```
1. Alice logs in → gets a Keycloak JWT (same as before)
   This time, the Keycloak admin has added a hardcoded claim mapper, so
   Alice's token also contains:
   "may_act": {
     "sub": "system:serviceaccount:default:chat-agent",
     "iss": "https://kubernetes.default.svc.cluster.local"
   }
   (This authorizes the chat-agent service account to act on Alice's behalf)

2. The chat-agent pod receives Alice's request and her JWT
   → The agent's K8s service account token is already mounted in the pod
     at /var/run/secrets/kubernetes.io/serviceaccount/token (auto-mounted by K8s)
   → The agentsts-adk SDK reads this file automatically

3. The SDK discovers the STS
   → Fetches http://enterprise-agentgateway:7777/.well-known/oauth-authorization-server
   → Reads the token_endpoint from the response: ".../oauth2/token"

4. The SDK calls the STS directly (not via the proxy):
   POST http://enterprise-agentgateway:7777/oauth2/token
   Content-Type: application/x-www-form-urlencoded

   grant_type=urn:ietf:params:oauth:grant-type:token-exchange
   &subject_token=<alice's-keycloak-jwt>
   &subject_token_type=urn:ietf:params:oauth:token-type:jwt
   &actor_token=<chat-agent's-k8s-sa-jwt>           ← read from mounted file
   &actor_token_type=urn:ietf:params:oauth:token-type:jwt

5. STS processes the exchange
   → Subject Validator (remote/JWKS):
     → Fetches Keycloak's JWKS
     → Verifies Alice's JWT signature, issuer, expiration ✓
     → Extracts sub="alice", scope="openid profile"
     → Extracts may_act claim ✓
   → Actor Validator (k8s):
     → Validates the SA token; with k8sConfig.audiences set it also runs
       a TokenReview (right audience, service account still exists) ✓
     → Actor identity: sub="system:serviceaccount:default:chat-agent",
       iss="https://kubernetes.default.svc.cluster.local"
   → Cross-validation:
     → may_act.sub == actor.sub? "system:serviceaccount:default:chat-agent" ✓
   → STS signs a new OBO JWT:
     {
       "iss": "enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777",
       "sub": "alice",
       "act": {
         "sub": "system:serviceaccount:default:chat-agent",
         "iss": "https://kubernetes.default.svc.cluster.local"
       },
       "aud": "service/default/mcp-backend.default.svc.cluster.local:8080",
       "scope": "openid profile",
       "exp": 1712275200,
       "iat": 1712188800
     }

6. The SDK caches the OBO token (respects exp with 5s buffer)
   → Injects it as Authorization: Bearer on outbound MCP tool calls

7. The chat-agent sends the request to the MCP server
   Authorization: Bearer <sts-signed-obo-jwt-with-act>

8. MCP server validates the OBO JWT
   → Fetches STS public keys from /.well-known/jwks.json
   → Verifies signature ✓
   → Checks iss = STS issuer ✓
   → Checks aud matches its own identity ✓
   → sub = "alice" → applies Alice's permissions ✓
   → act.sub = "system:serviceaccount:default:chat-agent"
     → CEL RBAC: checks agent is allowed to call this tool ✓
   → Audit log: "alice via chat-agent called query_database"
```

**Result:** Full audit trail, per-agent policies, and Alice's identity preserved. The trade-off: the agent needs to know about the STS and integrate with the SDK.

</details>

---

## Troubleshooting

Common errors you'll encounter when setting up token exchange, what causes them, and how to fix them.

### Exchange Never Triggers (Token Passes Through Unchanged)

**Symptom:** The downstream MCP server receives the original IdP JWT instead of an OBO token. No exchange happens.

**Causes and fixes:**

| Cause | How to Verify | Fix |
|-------|--------------|-----|
| JWT auth strips the token before the exchange | The route has `traffic.jwtAuthentication` without `preserveToken: true` | Set `preserveToken: true` on that JWT policy. |
| Missing `tokenExchange.mode` on the policy | Policy has no `tokenExchange` section | Add `tokenExchange: { mode: ExchangeOnly }` to the policy |
| `STS_URI` not configured | Check `EnterpriseAgentgatewayParameters` exists and is referenced by the Gateway | Create the Parameters resource with `STS_URI` and link it via `infrastructure.parametersRef` on the Gateway |
| Parameters not linked to Gateway | Gateway has no `infrastructure.parametersRef` | Add `parametersRef` pointing to your `EnterpriseAgentgatewayParameters` |
| Proxy pod not restarted after config change | Proxy pod still has old env vars | `kubectl rollout restart deployment` on the proxy (or delete the Gateway and recreate) |

**Debug steps:**
```bash
# 1. Check if the proxy has STS env vars
kubectl exec -n agentgateway-system deploy/agentgateway-proxy -- env | grep STS

# 2. Check policy status
kubectl get enterpriseagentgatewaypolicies -o yaml | grep -A5 tokenExchange

# 3. Look at proxy logs for exchange attempts
kubectl logs -n agentgateway-system deploy/agentgateway-proxy | grep -i "token exchange\|sts\|exchange"
```

### STS Returns 400 (Bad Request)

**Symptom:** The proxy calls the STS, but the STS rejects the exchange with a 400 error.

| Cause | Error Message | Fix |
|-------|--------------|-----|
| Subject token expired | `"error": "invalid_grant"` | The user's IdP JWT has expired. The client needs to refresh it before making the request. |
| Subject token signature invalid | `"error": "invalid_grant"` | The `subjectValidators` JWKS URL is wrong or unreachable. Verify it points to the correct IdP JWKS endpoint. |
| Subject token issuer mismatch | `"error": "invalid_grant"` | The `subjectValidators` expect tokens from issuer A, but the token is from issuer B. Check the JWKS URL matches the IdP. |
| Missing `may_act` claim (delegation) | Description: `subject token does not contain may_act claim` | The subject token doesn't contain a `may_act` claim authorizing the actor. Add a hardcoded claim mapper in your IdP. |
| `may_act` doesn't match actor | Description: `actor subject ... does not match may_act claim` | `may_act.sub` in the subject token must equal the actor token's `sub`. Verify the K8s SA namespace and name. |
| Requested scope not held (2026.11.0+) | `"error": "invalid_scope"` | The request's `scope` asks for something the subject token doesn't hold. Request fewer scopes, or omit `scope`. |
| Issued token would expire at once | `"error": "invalid_grant"`, `subject token is expired` or `actor token is expired` | The subject or actor token has less than a second left. Refresh it. |
| Wrong `grant_type` | `"error": "unsupported_grant_type"` | The STS received a non-RFC-8693 request. If using Entra ID, note it uses `jwt-bearer` not `token-exchange`. |

**Debug steps:**
```bash
# 1. Decode the subject token to check claims
echo "<jwt>" | cut -d. -f2 | base64 -d 2>/dev/null | jq .

# 2. Check may_act claim exists (delegation only)
echo "<jwt>" | cut -d. -f2 | base64 -d 2>/dev/null | jq '.may_act'

# 3. Check the actor token identity
ACTOR=$(kubectl create token my-agent -n default --duration=60s)
echo "$ACTOR" | cut -d. -f2 | base64 -d 2>/dev/null | jq '{sub, iss}'

# 4. Verify the subjectValidator JWKS URL is reachable from the STS pod
kubectl exec -n agentgateway-system deploy/enterprise-agentgateway -- \
  curl -s http://keycloak.keycloak.svc.cluster.local:8080/realms/my-realm/protocol/openid-connect/certs | jq .keys[0].kid
```

### STS Returns 401/403 (Unauthorized)

**Symptom:** The proxy or agent can't authenticate to the STS endpoint.

| Cause | Fix |
|-------|-----|
| `STS_AUTH_TOKEN` file doesn't exist | Verify the token file path. Default: `/var/run/secrets/xds-tokens/xds-token`. Check if it's mounted in the proxy pod. |
| `STS_AUTH_TOKEN` is expired or invalid | The token file may contain a stale token. Check if the token volume mount is configured correctly. |
| API Validator rejects the caller's token | The `apiValidator` in Helm values is configured to validate against a specific JWKS. Ensure the proxy's auth token is signed by a key in that JWKS. |

### Downstream Rejects the OBO Token

**Symptom:** The exchange succeeds (STS returns an OBO token), but the downstream MCP server rejects it with 401.

| Cause | How to Verify | Fix |
|-------|--------------|-----|
| Downstream trusts the wrong issuer | Decode the OBO token; check `iss` | Configure the downstream (or a gateway JWT policy in front of it) to trust the STS issuer, such as `enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777`. |
| JWKS endpoint unreachable from downstream | `curl` the JWKS URL from the MCP server pod | Ensure the MCP server can reach the STS at port 7777. Check K8s DNS and network policies. |
| Audience mismatch | Decode the OBO token; check `aud` | The `aud` claim must match an audience the downstream accepts (or the JWT provider's `audiences`). Check the `resource` parameter format. |
| OBO token expired | Decode the OBO token; check `exp` | The OBO token expires at the earliest of `tokenExpiration` (default `1h`) and the subject token's `exp`. Raising `tokenExpiration` does not help past the user's own token; refresh it. |

**Debug steps:**
```bash
# 1. Check what the downstream actually received
# (if you control the MCP server, log the Authorization header)
kubectl logs deploy/mcp-server | grep -i "auth\|token\|jwt"

# 2. Decode the OBO token to verify claims
echo "<obo-jwt>" | cut -d. -f2 | base64 -d 2>/dev/null | jq '{iss, sub, aud, act, exp}'

# 3. Verify the STS JWKS is reachable from the MCP server
kubectl exec deploy/mcp-server -- curl -s \
  http://enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777/.well-known/jwks.json | jq .keys[0].kid
```

### CEL RBAC Denies Access

**Symptom:** The OBO token is valid, but a CEL authorization rule rejects the request.

| Cause | Fix |
|-------|-----|
| Policy checks `jwt.act` but token has no `act` (impersonation) | Either switch to agent-initiated delegation (include actor token), or update the CEL expression to not require `act` |
| Wrong K8s SA name in CEL expression | `jwt.act.sub` is the full K8s SA path: `system:serviceaccount:{namespace}:{name}`. Verify namespace and name match. |
| `groups` claim missing from OBO token | The STS copies extra subject claims only from its allowlist (`allowedSubjectClaims`, empty by default). For group rules at the gateway, use gateway-mediated exchange: CEL then sees the inbound IdP token's `jwt.groups`. |

### Debugging Checklist

When something isn't working, check these in order:

```
1. Does the proxy have STS_URI and STS_AUTH_TOKEN?
   → kubectl exec proxy -- env | grep STS

2. Is JWT auth set with preserveToken: true, and tokenExchange on the backend?
   → kubectl get enterpriseagentgatewaypolicies -o yaml

3. Is the subjectValidators JWKS URL reachable from the STS?
   → kubectl exec enterprise-agentgateway -- curl <jwks-url>

4. Is the user's JWT valid (not expired, correct issuer)?
   → Decode it: echo "<jwt>" | cut -d. -f2 | base64 -d | jq '{iss, sub, exp}'

5. Does the OBO token have the right claims?
   → Decode it the same way, check iss, sub, aud, act

6. Can the downstream reach the STS JWKS?
   → kubectl exec mcp-server -- curl <sts-jwks-url>

7. Does the aud match what the downstream expects?
   → Compare OBO token aud with the audiences the downstream accepts
```

> **Hands-on debugging:** [Module G4](../agentic-platform-demo/modules/G4-token-flow-obo.md) calls a `whoami` tool that reports the caller and the token's issuer, which shows whether the exchange happened.

---

## Customer Conversation Guide

Use this section to qualify whether token exchange is the right pattern for a customer's architecture, and which mode to recommend.

### Discovery Questions

Ask these early in the conversation to understand the customer's requirements:

| Question | Why It Matters |
|----------|---------------|
| **"Do your downstream services need to know who the user is?"** | If no — passthrough or static secrets may be sufficient. If yes — token exchange is needed. |
| **"Do your downstream services need to know which agent made the call?"** | If yes — delegation (dual identity with `sub` + `act`). If no — impersonation is simpler. |
| **"How many identity providers do you have?"** | Multiple IdPs is the strongest driver for token exchange — it unifies trust into a single STS issuer instead of every downstream trusting every IdP. |
| **"Do you need per-user audit trails on downstream services?"** | If yes — you need the user's identity in the token. Token exchange preserves `sub` while cleaning up IdP-specific claims. |
| **"Does your IdP support RFC 8693?"** | Determines whether to use the built-in STS, the IdP as an external STS, or a hybrid approach. See the [Provider Guide](#external-idp--sts-provider-guide). |
| **"Do you have any token revocation requirements?"** | If they need instant revocation — discuss opaque tokens (external STS) or short-lived JWTs. See [FAQ: Why JWTs?](#faq-why-jwts-and-not-opaque-tokens). |
| **"Are your agents running in Kubernetes?"** | K8s service account tokens are the natural actor token for delegation. Non-K8s agents need a different actor identity strategy. |
| **"Do you want zero code changes to your agents?"** | If yes — gateway-mediated (`ExchangeOnly`) is the answer. Agent never knows the STS exists. |

### When to Recommend Each Pattern

```
                  Does the downstream need to know WHO the user is?
                  │
                  ├─ NO → Does the downstream need any auth at all?
                  │        │
                  │        ├─ NO → Passthrough (no auth)
                  │        │
                  │        └─ YES → Static Secret Injection
                  │                 (validate inbound JWT, replace with shared API key)
                  │
                  └─ YES → Does the downstream need to know WHICH AGENT made the call?
                           │
                           ├─ NO → Token Exchange: Impersonation
                           │       │
                           │       ├─ Want zero agent code changes?
                           │       │   └─ YES → Gateway-Mediated (ExchangeOnly)
                           │       │
                           │       └─ Agent needs custom scopes/audience?
                           │           └─ YES → Agent-Initiated (omit actor token)
                           │
                           └─ YES → Token Exchange: Delegation
                                    │
                                    └─ Agent-Initiated (include actor token)
                                       Requires: may_act claim in IdP token
                                                 + K8s SA token as actor
```

### Pattern Comparison for Customer Discussions

| Pattern | User Identity? | Agent Identity? | Code Changes? | Complexity | Best For |
|---------|---------------|-----------------|---------------|------------|----------|
| **Passthrough** | IdP-dependent | No | None | Lowest | Downstream already trusts the IdP, no multi-IdP, no token cleanup needed |
| **Static Secret** | No | No | None | Low | Downstream uses a shared API key (no per-user access control needed) |
| **Impersonation (gateway-mediated)** | Yes | No | None | Medium | Most common — per-user identity downstream, zero agent changes |
| **Impersonation (agent-initiated)** | Yes | No | SDK/HTTP | Medium | Agent needs control over scopes or audience |
| **Delegation** | Yes | Yes | SDK/HTTP | Highest | Audit trails, per-agent policies, multi-agent environments |

### Common Customer Scenarios

**Scenario 1: "We have Okta for SSO and want our agents to call internal MCP tools with user context."**

→ **Recommendation:** Gateway-mediated impersonation with AGW built-in STS.
- Okta as IdP (inbound auth), AGW STS for exchange
- `subjectValidators` points to Okta's JWKS
- Zero agent code changes — proxy handles everything
- Downstream MCP servers trust one issuer (the STS)

**Scenario 2: "We need audit trails showing which agent accessed data on behalf of which user."**

→ **Recommendation:** Agent-initiated delegation.
- Requires `may_act` claim in user tokens (IdP configuration)
- Agent integrates with `agentsts-adk` SDK
- OBO tokens include both `sub` (user) and `act` (agent)
- CEL RBAC can enforce per-agent policies

**Scenario 3: "We have multiple IdPs (Okta for employees, Azure AD for partners) and want a unified trust model."**

→ **Recommendation:** Gateway-mediated impersonation with AGW built-in STS.
- Configure `subjectValidators` with one entry per IdP (or use a single IdP federation point)
- All downstream services trust one issuer (the STS) regardless of which IdP the user came from
- Eliminates the N×M trust problem (N IdPs × M downstreams)

**Scenario 4: "We need instant token revocation for compliance."**

→ **Recommendation:** Either short-lived JWTs (simplest) or external STS with opaque tokens (most control).
- **Short-lived JWTs:** Set `tokenExchange.tokenExpiration` to `5m`. Tokens expire fast, no introspection needed. Gap: 5-minute replay window.
- **Opaque tokens:** Use Ory Hydra or PingFederate as external STS. MCP servers call introspection per request. Trade-off: network call per request, STS availability dependency.

**Scenario 5: "We use Entra ID, and our MCP servers call Microsoft Graph as the user."**

**Recommendation:** the Entra on-behalf-of preset, `backend.entTokenExchange.entra`.
- The proxy calls Entra's token endpoint directly; no STS.
- Graph only accepts Entra tokens, so the Solo STS can't help here.
- Each hop's app registration must match the incoming token's audience.

**Scenario 6: "Our agents need each user's own GitHub (or Atlassian) token."**

**Recommendation:** connectors (`entConnector`), not token exchange.
- Each user connects the upstream once; the identity service keeps the credential.
- See [Upstream OAuth Credentials: Connectors](#upstream-oauth-credentials-connectors).

**Scenario 7: "Our agents are not in Kubernetes."**

→ **Recommendation:** Gateway-mediated impersonation (no actor token needed) or agent-initiated with a custom actor identity.
- Gateway-mediated doesn't need an actor token — works with any agent platform
- For delegation: the agent needs any JWT the STS can validate as an actor. Options: a short-lived JWT from a dedicated IdP client, a custom token service, or application-level API keys mapped to agent identities.

### Objection Handling

| Objection | Response |
|-----------|----------|
| "We already forward tokens — why add complexity?" | Token exchange is about trust boundaries. Forwarding works with one IdP and one downstream. At scale (multiple IdPs, multiple downstreams, multiple agents), each downstream must trust every IdP. Token exchange collapses this to one trust relationship. Also, forwarding leaks IdP-specific claims (`realm_access`, `session_state`) to every downstream. |
| "Can't we just use mutual TLS instead?" | mTLS authenticates the **connection** (which service is calling), not the **user**. Token exchange authenticates the **user** (who requested the action). They're complementary — you can use mTLS between agent and gateway, and token exchange for user identity propagation. |
| "Our IdP already does token exchange — why use AGW's STS?" | If your IdP supports RFC 8693, the proxy can exchange there directly with `backend.auth.oauthTokenExchange` (or the Okta, Google or Entra presets). AGW's built-in STS is useful when: (a) your IdP doesn't support RFC 8693 (Auth0, older Okta), (b) you want the STS colocated with the gateway for latency, (c) you want to avoid IdP vendor lock-in on the exchange logic. |
| "This seems like overkill for our use case." | Start with the simplest pattern. If your agent calls one downstream and the IdP token is fine as-is, use passthrough. Token exchange becomes valuable when you add: multiple agents, multiple downstreams, audit requirements, or multi-IdP environments. It's a spectrum — you can start simple and add exchange later without changing downstream services (just add the policy). |
| "What about performance? Isn't an extra hop slow?" | The built-in STS runs in-cluster (microseconds of network latency). JWT signing is ~1ms. The bigger cost is NOT using exchange — without it, every downstream independently validates against every IdP's JWKS. With exchange, downstreams cache one JWKS. Also, gateway-mediated exchange adds no latency from the agent's perspective — the proxy handles it in the request path. |

---

## FAQ: Why JWTs and Not Opaque Tokens?

The built-in STS always issues **JWTs** (signed, self-contained tokens) — not opaque tokens (random strings that require introspection). This is a deliberate design choice.

### JWT vs Opaque Token

| | JWT | Opaque Token |
|---|---|---|
| **Contains claims?** | Yes — `iss`, `sub`, `act`, `aud`, `scope` embedded in the token | No — just a random reference string |
| **Validation** | Local — verify signature against JWKS (no network call) | Remote — call the issuer's introspection endpoint on every request |
| **Revocation** | Hard — token is valid until `exp` (no revocation list by default) | Easy — delete from issuer's store, next introspection fails |
| **Size** | Larger (~500-1000 chars) | Smaller (~32-64 chars) |
| **Privacy** | Claims visible to anyone with the token (base64-encoded, not encrypted) | Claims stay at the issuer |

**Why AGW uses JWTs:** The gateway sits in the hot path — every MCP request passes through it. JWT validation is a local cryptographic check (microseconds) against cached JWKS keys — the gateway fetches the IdP's public keys once and caches them for **5 minutes** (default, configurable via `cacheDuration`). During that window, every JWT is validated locally with zero network calls. When the cache expires, keys are refetched on the next request. Opaque token introspection, by contrast, requires a network round-trip to the STS on **every single request** (milliseconds + availability dependency). For a gateway handling high-throughput agent traffic, local validation with cached keys is critical.

### Can I Use Opaque Tokens with an External STS?

**Partially.** If you use an external STS that issues opaque tokens, AGW's proxy will forward whatever token the STS returns. However, AGW's JWT validation (`traffic.jwtAuthentication`) only supports **JWKS-based JWT validation** — it cannot call an introspection endpoint. So you have two options:

**Option A: External STS issues JWTs (recommended)**

The external STS issues JWTs signed with its own key. AGW validates them via JWKS like normal. You get the benefits of an external STS (separate trust domain, custom claim logic) with local validation.

**Option B: External STS issues opaque tokens, MCP server handles introspection**

Skip AGW's downstream auth and let the MCP server validate opaque tokens itself:

```
┌────────┐   IdP JWT    ┌─────────────┐  opaque token  ┌─────────────┐
│ Client │─────────────►│ Agent       │───────────────►│ MCP Server  │
│        │              │ Gateway     │                │             │
└────────┘              │             │                │ Calls STS   │
                        │ Exchanges   │                │ introspect  │
                        │ at external │                │ endpoint    │
                        │ STS         │                │ per request │
                        └──────┬──────┘                └──────┬──────┘
                               │                              │
                        ┌──────▼──────┐                       │
                        │ External    │◄──────────────────────┘
                        │ STS         │  POST /introspect
                        │             │  token=<opaque>
                        │ Issues      │  → { active: true,
                        │ opaque      │    sub: "alice", ... }
                        │ tokens      │
                        └─────────────┘
```

Configuration changes vs the standard flow:

1. **`EnterpriseAgentgatewayPolicy`:** `backend.auth.oauthTokenExchange` pointing at the external STS token endpoint ([Example 4](#example-4-external-sts)).
2. **Inbound validation (optional):** a `traffic.jwtAuthentication` policy on the IdP issuer, with `preserveToken: true`. The gateway forwards the opaque token without validating it.
3. **MCP server:** must call the external STS introspection endpoint (`POST /introspect` per [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662)) on every request to validate the opaque token and extract claims.

> **See also:** [Standard token exchange (RFC 8693)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/standard/).

**Trade-offs of Option B:**

- AGW validates the inbound IdP JWT but does not enforce auth on the exchanged opaque token downstream — the MCP server is responsible for introspection
- Every MCP server needs introspection logic + network access to the external STS
- A network call per request on the hot path (introspection latency + STS availability dependency)
- If the external STS goes down, all token validation fails (no local fallback)
- Every MCP server must implement introspection independently (or use a shared library/sidecar)

**If you need easy revocation** (the main reason to want opaque tokens), consider **short-lived JWTs** instead — set `tokenExchange.tokenExpiration` to a short duration (e.g., `5m`). You get the same practical benefit (tokens expire quickly, limiting the replay window) without needing introspection infrastructure.

---

## External IdP / STS Provider Guide

This section covers how to integrate AGW token exchange with common identity providers. Each provider has different capabilities and configuration requirements.

### Provider Comparison

| Provider | RFC 8693 Token Exchange | OBO Grant Type | Token Format | Introspection (RFC 7662) | AGW Integration |
|---|---|---|---|---|---|
| **AGW Built-in STS** | Yes | — | JWT | No (JWKS only) | Native — Examples 1-3 above |
| **Keycloak** | Yes | — | JWT | Yes | Fully compatible; the IdP in module G4 |
| **Okta** | Yes (Custom Auth Server) | — | JWT | Yes | `oauthTokenExchange` or the `okta` preset; see below |
| **Microsoft Entra ID** | No (uses `jwt-bearer`) | `urn:ietf:params:oauth:grant-type:jwt-bearer` | JWT | No | The `entTokenExchange.entra` preset; see below |
| **Auth0** | No | — | JWT | No | Use as IdP only (inbound auth), not as external STS |
| **Google Cloud STS** | Yes | — | OAuth access token | No | The `google` preset, for GCP workload identity; see below |
| **PingFederate** | Yes | — | JWT or reference token | Yes | Compatible — similar to Keycloak setup |
| **Ory Hydra** | Yes | — | JWT or opaque | Yes | Fully compatible — only OSS STS with native opaque tokens |

---

### Keycloak

Keycloak is used throughout this doc and the lab examples. It supports RFC 8693 natively and is the simplest external STS to integrate with AGW.

**As IdP (inbound auth):** Standard OIDC: Authorization Code Flow or Direct Access Grant. Configure `traffic.jwtAuthentication` or `subjectValidators` with the Keycloak realm's JWKS URL.

**As external STS:** Point `backend.auth.oauthTokenExchange` at Keycloak's token endpoint. Keycloak validates the subject token and issues a new JWT signed by the realm's key.

**Key details:**
- Token endpoint: `https://{host}/realms/{realm}/protocol/openid-connect/token`
- JWKS: `https://{host}/realms/{realm}/protocol/openid-connect/certs`
- Token exchange must be enabled per-client (disabled by default): Admin Console → Clients → {client} → Settings → "token-exchange" fine-grained permission
- Always returns JWTs (no opaque token option)
- Supports `may_act` via hardcoded claim mapper (see [Delegation section](#delegation-dual-identity))

**AGW configuration:** See [Example 1](#example-1-built-in-sts--gateway-mediated-exchange-impersonation) (as IdP) or [Example 4](#example-4-external-sts) (as external STS).

> **Hands-on:** [Module G4](../agentic-platform-demo/modules/G4-token-flow-obo.md) uses Keycloak as the IdP with the built-in STS.

---

### Okta

Okta supports RFC 8693 token exchange on **Custom Authorization Servers** (requires the API Access Management product in production). The Org Authorization Server does not support token exchange.

> **Docs:** [Set up OAuth 2.0 On-Behalf-Of Token Exchange](https://developer.okta.com/docs/guides/set-up-token-exchange/main/) · [Authorization Servers](https://developer.okta.com/docs/concepts/auth-servers/)

**As IdP (inbound auth):** Standard OIDC. Configure `traffic.jwtAuthentication` or `subjectValidators` with the Custom Authorization Server's JWKS URL.

**As external STS:** Point `backend.auth.oauthTokenExchange` (or the `entTokenExchange.okta` preset) at the Custom Authorization Server's token endpoint. Okta validates the subject token against access policies and issues a new JWT.

**Key details:**
- Token endpoint: `https://{yourOktaDomain}/oauth2/{authServerId}/v1/token`
- JWKS: `https://{yourOktaDomain}/oauth2/{authServerId}/v1/keys`
- Discovery: `https://{yourOktaDomain}/oauth2/{authServerId}/.well-known/oauth-authorization-server`
- Default Custom Authorization Server uses `default` as the `authServerId`
- Always returns JWTs from Custom Authorization Servers
- Token exchange grant type must be enabled on the service app: Admin Console → Applications → {service app} → General → Grant type → Advanced → Token Exchange
- Requires access policies and rules on the authorization server that allow the service app + scopes
- Supports **trusted servers** for cross-authorization-server exchange (one auth server trusts tokens from another)
- Client authentication: Base64-encoded `client_id:client_secret` in the `Authorization: Basic` header

**Okta-specific exchange request parameters:**

```
POST https://{yourOktaDomain}/oauth2/{authServerId}/v1/token
Authorization: Basic {base64(client_id:client_secret)}
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token={access_token_from_IdP}
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&scope=api:access:read api:access:write
&audience={authorization_server_audience}
```

**Okta setup checklist:**

1. Create a **Custom Authorization Server** (or use `default`) with custom scopes
2. Create a **native app** for the client (Authorization Code + PKCE)
3. Create a **service app** (API Services) for the middle-tier service (AGW proxy or agent)
4. Enable **Token Exchange** grant type on the service app
5. Create **access policies** + rules that allow the service app to request the custom scopes
6. If using a second authorization server, add the first as a **trusted server**

**AGW configuration (Okta as external STS), shape only:**

```yaml
# EnterpriseAgentgatewayPolicy
spec:
  backend:
    auth:
      oauthTokenExchange:
        url: https://{yourOktaDomain}/oauth2/{authServerId}/v1/token
        audiences: ["{authorization_server_audience}"]
        scopes: ["api:access:read"]
        clientAuth:
          clientId: "{service_app_client_id}"
          secretRef: { name: okta-service-app, key: client_secret }
```

> **Note:** When Okta is both the IdP and the token exchange server, the inbound JWT policy and `oauthTokenExchange` point at the same Okta domain. The JWT policy validates the inbound token (keep it with `preserveToken: true`); `oauthTokenExchange` is where the proxy sends the exchange.

---

### Microsoft Entra ID (Azure AD)

Entra ID does **not** support RFC 8693 (`urn:ietf:params:oauth:grant-type:token-exchange`). Instead, it uses its own OBO grant type: `urn:ietf:params:oauth:grant-type:jwt-bearer`. An RFC 8693 request to Entra fails with `unsupported_grant_type`, so use the Entra preset below.

> **Docs:** [Microsoft identity platform and OAuth 2.0 On-Behalf-Of flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow) · [AGW Entra OBO](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra/)

**Entra's `jwt-bearer` grant (not RFC 8693):**

```
POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&client_id={middle_tier_client_id}
&client_secret={middle_tier_client_secret}
&assertion={user_access_token}
&scope=https://graph.microsoft.com/.default
&requested_token_use=on_behalf_of
```

Key differences from RFC 8693:
- Uses `assertion` instead of `subject_token`
- Uses `requested_token_use=on_behalf_of` instead of `subject_token_type`
- Requires `client_secret` or `client_assertion` (certificate) — the middle-tier app must authenticate
- Always returns JWTs
- No `actor_token` concept — the middle-tier app's identity is implicit from `client_id`

**AGW integration options:**

**Option A: the Entra on-behalf-of preset (recommended)**

`backend.entTokenExchange.entra` sends the `jwt-bearer` request **from the proxy to Entra directly**. No STS, no `STS_URI`, no Helm `tokenExchange` settings. From the [Entra OBO docs](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra/):

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: entra-obo-policy
  namespace: agentgateway-system
spec:
  targetRefs:
  - group: enterpriseagentgateway.solo.io
    kind: EnterpriseAgentgatewayBackend
    name: graph-me-mcp
  backend:
    entTokenExchange:
      entra:
        tenantId: "${ENTRA_TENANT_ID}"            # a GUID; not a domain, not "common"
        scopes:
        - https://graph.microsoft.com/User.Read
        clientAuth:
          clientId: "${ENTRA_CLIENT_ID}"           # must match the incoming token's audience
          clientSecretRef:                         # or certificateKeyPairRef
            name: entra-obo-client-secret
            key: client_secret
        backendRef:                                # a backend for login.microsoftonline.com
          group: agentgateway.dev
          kind: AgentgatewayBackend
          name: entra-login
```

- **Client auth:** a client secret, or a certificate (`certificateKeyPairRef`, a TLS secret).
- **Validate first:** the preset does not validate the user's token. Add JWT authentication on the Entra tenant's JWKS, with `preserveToken: true` so the preset still finds the token.
- **Deprecated:** `backend.tokenExchange.entra`, which sent the exchange through the STS.
- **Multi-hop:** each hop needs its own policy and app registration, matching the audience of the token it receives.

**Option B: Entra as IdP only + AGW built-in STS**

Use Entra as the IdP (inbound auth) and AGW's built-in STS for the exchange, when your own downstreams should trust one STS issuer. The `subjectValidators` use Entra's JWKS:

```yaml
# Helm values
tokenExchange:
  enabled: true
  subjectValidators:
  - validatorType: remote
    remoteConfig:
      url: "https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys"
```

```yaml
# EnterpriseAgentgatewayPolicy
spec:
  traffic:
    jwtAuthentication:
      mode: Strict
      preserveToken: true
      providers:
      - issuer: "https://login.microsoftonline.com/{tenant}/v2.0"
        audiences:
        - "{client_id}"            # App registration's Application (client) ID
        jwks:
          remote:
            backendRef: { name: entra-login, kind: AgentgatewayBackend, group: agentgateway.dev }
            jwksPath: /{tenant}/discovery/v2.0/keys
  backend:
    tokenExchange:
      mode: ExchangeOnly
```

Note: Entra tokens carry `scp`, not `scope`, so in 2026.11.1 the STS does not check requested scopes against them.

**Entra-specific notes:**
- For JWT validation the tenant can be a GUID, `common`, `organizations`, or `consumers`. The OBO preset needs the GUID.
- JWKS URL: `https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys`
- Issuer format: `https://login.microsoftonline.com/{tenant}/v2.0` (v2.0 endpoint) or `https://sts.windows.net/{tenant}/` (v1.0)
- Entra access tokens include `oid` (object ID) in addition to `sub` — the `sub` is a pairwise identifier (different per app), while `oid` is the user's unique directory ID
- Multi-tenant apps: set `audiences` to include both the client ID and `api://{client_id}`

---

### Google Cloud STS

Google Cloud STS supports RFC 8693 but is specialized for **workload identity federation** — exchanging external identity tokens (from AWS, Azure, OIDC providers) for Google Cloud access tokens. It is not a general-purpose STS.

> **Docs:** [STS API reference](https://cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token) · [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation)

**Key details:**
- Token endpoint: `https://sts.googleapis.com/v1/token`
- Uses `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693 compliant)
- Returns Google OAuth 2.0 access tokens (opaque to external consumers)
- `audience` must be a full GCP resource name (workload identity pool provider)
- Primarily for authenticating workloads running outside GCP to access GCP APIs

**AGW integration:**
- **GCP APIs with an exchanged token:** the `backend.entTokenExchange.google` preset runs the exchange in the proxy. See [Identity provider exchange](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/).
- **Google as IdP** for the built-in STS:

```yaml
# Helm values: subjectValidators trust Google OIDC
tokenExchange:
  subjectValidators:
  - validatorType: remote
    remoteConfig:
      url: "https://www.googleapis.com/oauth2/v3/certs"
```

---

### Auth0

Auth0 does **not** support RFC 8693 token exchange. It cannot be used as an external STS with AGW.

> **Note:** Auth0's "Token Exchange" feature (if available) refers to Native SSO or impersonation flows, not RFC 8693.

**AGW integration:** Auth0 works as an **IdP only** (inbound auth):

```yaml
# Helm values: subjectValidators trust Auth0
tokenExchange:
  subjectValidators:
  - validatorType: remote
    remoteConfig:
      url: "https://{yourAuth0Domain}/.well-known/jwks.json"

# EnterpriseAgentgatewayPolicy (inbound validation)
spec:
  traffic:
    jwtAuthentication:
      preserveToken: true
      providers:
      - issuer: "https://{yourAuth0Domain}/"     # Note trailing slash
        audiences:
        - "{api_identifier}"                      # Auth0 API audience
        jwks:
          remote:
            backendRef: { name: auth0, kind: AgentgatewayBackend, group: agentgateway.dev }
            jwksPath: /.well-known/jwks.json
```

For token exchange, use AGW's built-in STS or another RFC 8693-compliant external STS.

---

### Ory Hydra

Ory Hydra is the only open-source provider that supports RFC 8693 token exchange **and** native opaque tokens. This makes it a production option when you need opaque tokens.

> **Docs:** [Ory Hydra](https://www.ory.sh/docs/hydra/) · [Token Exchange](https://www.ory.sh/docs/oauth2-oidc/token-exchange)

**Key details:**
- Token endpoint: `https://{hydra-public}/oauth2/token`
- JWKS: `https://{hydra-public}/.well-known/jwks.json`
- Supports RFC 8693 (`urn:ietf:params:oauth:grant-type:token-exchange`)
- Can issue **opaque tokens** (reference tokens) natively — no custom code needed
- Supports RFC 7662 introspection (`POST /oauth2/introspect`) for opaque tokens
- Open source (Apache 2.0)

**AGW configuration (Hydra as external STS with opaque tokens):**

```yaml
# EnterpriseAgentgatewayPolicy: exchange at Hydra in the proxy (shape only)
spec:
  backend:
    auth:
      oauthTokenExchange:
        url: https://{hydra-public}/oauth2/token
        clientAuth:
          clientId: "{hydra_client_id}"
          secretRef: { name: hydra-client, key: client_secret }
```

Validate the inbound IdP JWT with a `traffic.jwtAuthentication` policy (`preserveToken: true`).

The MCP server introspects opaque tokens at `https://{hydra-admin}/oauth2/introspect`.

---

### PingFederate / Ping Identity

PingFederate supports RFC 8693 token exchange and can issue both JWTs and **reference tokens** (opaque). It also supports RFC 7662 introspection.

> **Docs:** [PingFederate Token Exchange](https://docs.pingidentity.com/pingfederate/latest/administrators_reference_guide/pf_c_tokenExchangeProcessorPolicies.html)

**Key details:**
- Token endpoint: `https://{pingfederate}/as/token.oauth2`
- JWKS: `https://{pingfederate}/pf/JWKS`
- Supports RFC 8693 with configurable token exchange processor policies
- Can issue reference tokens (opaque) via access token manager configuration
- Supports RFC 7662 introspection
- Token exchange must be enabled via processor policies in the admin console

**AGW configuration:** Same pattern as Keycloak or Okta: `backend.auth.oauthTokenExchange` to PingFederate's token endpoint, and `traffic.jwtAuthentication` on the IdP's JWKS.

---

### Integration Decision Tree

```
Does your IdP support RFC 8693 token exchange?
│
├─ YES (Keycloak, Okta, Ory Hydra, PingFederate, Google Cloud STS)
│   │
│   ├─ Do you want the IdP to be the external STS?
│   │   │
│   │   ├─ YES → Example 4: oauthTokenExchange → IdP token endpoint
│   │   │         jwtAuthentication → same IdP (validates inbound JWT)
│   │   │
│   │   └─ NO → Examples 1-3: Use AGW built-in STS
│   │            subjectValidators → IdP JWKS (validates inbound JWT)
│   │
│   └─ Do you need opaque tokens?
│       │
│       ├─ YES → Ory Hydra or PingFederate (native opaque)
│       │         MCP server must implement RFC 7662 introspection
│       │
│       └─ NO → Any RFC 8693 provider works (JWT exchange)
│
├─ NO, uses jwt-bearer (Entra ID)
│   │
│   ├─ Use the entTokenExchange.entra preset (Option A, recommended)
│   │
│   └─ Or use Entra as IdP only + AGW built-in STS (Option B)
│
└─ NO, no token exchange support (Auth0)
    │
    └─ Use as IdP only + AGW built-in STS
```

---

## Glossary

| Term | JWT Claim | What It Means |
|---|---|---|
| **OBO (On-Behalf-Of)** | — | A pattern where a service (the agent) acts on behalf of a user. The resulting token proves both "who the user is" and optionally "which agent is acting for them." |
| **STS (Security Token Service)** | — | A server that exchanges one token for another. You give it a user's JWT, and it gives you back a new JWT signed by the STS. AGW has one built in at port `7777`. |
| **Subject Token** | — | The user's original JWT from the identity provider (Keycloak, Okta, Auth0, etc.). This is the token being exchanged — it represents "who the user is." The `sub` (subject) claim in the OBO token comes from this token. |
| **Actor Token** | — | The agent's identity token — a Kubernetes service account JWT. Automatically mounted by K8s into every pod at `/var/run/secrets/kubernetes.io/serviceaccount/token`. This represents "which agent is making the call." Only used in delegation. |
| **Subject** | `sub` | The user's identity — carried from the subject token into the OBO token. Example: `"sub": "user-123"`. |
| **Actor** | `act` | Nested object identifying the agent that is acting on behalf of the user. Only present in delegation tokens. In an agent chain, earlier actors nest inside it. Example: `"act": { "sub": "system:serviceaccount:ns:sa" }`. |
| **Issuer** | `iss` | Who signed the token. In OBO tokens, this is the STS (e.g. `"iss": "enterprise-agentgateway.agentgateway-system.svc.cluster.local"`), not the original IdP. Downstream services trust this issuer. |
| **Audience** | `aud` | Who the token is intended for. Set by the `resource` parameter during exchange. Example: `"aud": "mcp-server.default.svc.cluster.local"`. Downstream services should verify this matches their own identity. |
| **May Act** | `may_act` | A claim in the user's JWT that explicitly authorizes a specific agent to perform delegation. Without it, the STS rejects delegation requests. Example: `"may_act": { "sub": "system:serviceaccount:ns:sa" }`. |
| **Scope** | `scope` | Space-delimited permissions in the OBO token. Can be downscoped during exchange (request fewer than the original token granted). Example: `"scope": "read:data write:data"`. |
| **Delegation** | `sub` + `act` | An exchange that preserves both identities. The OBO token contains `sub` (user) + `act` (agent). Downstream can enforce policies on both. |
| **Impersonation** | `sub` only | An exchange that preserves only the user's identity. The OBO token contains `sub` (user) with no `act` claim. The agent is invisible to downstream. |
| **Connector** | — | A declared upstream OAuth provider (`entConnector`). Each user connects it once per MCP target; the identity service stores that user's upstream token and the gateway injects it. Replaces interactive elicitation. |
| **OBO Token** | — | The new JWT issued by the STS after exchange. Signed by the STS (not the original IdP). This is what the downstream service receives. |
| **Gateway-Mediated** | — | The proxy (data plane) calls the STS automatically — your agent doesn't need to know the STS exists. With the Solo STS, always produces impersonation tokens. |
| **Agent-Initiated** | — | The agent calls the STS directly. Supports both delegation (with actor token) and impersonation (without). Required for delegation; optional for impersonation when the agent needs control over exchange parameters. |

---

## Reference

- [Token exchange options](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/)
- [About the Solo STS](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/about/) · [Impersonation](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/impersonation/) · [Delegation](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/delegation/)
- [Standard token exchange (RFC 8693)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/standard/) · [JWT bearer grant](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/jwt-bearer/)
- [Microsoft Entra ID OBO preset](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra/) · [Identity provider exchanges](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/)
- [Connectors](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/about/) · [Identity service](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/identity-service/about/) · [STS elicitation (brokered)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/elicitation/)
- [JWT authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/about/) · [MCP auth](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/about/)
- [Enterprise API reference](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/reference/api/solo/) · [Helm reference](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/reference/helm/)
- [Module G4: OBO via the gateway token service](../agentic-platform-demo/modules/G4-token-flow-obo.md) (delegation module G9 coming)
- [RFC 8693: OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)
- [Setting up A2A OAuth User Delegation (Blog)](https://www.solo.io/blog/setting-up-a2a-oauth-user-delegation)
- [MCP Authorization Patterns for Upstream API Calls (Blog)](https://www.solo.io/blog/mcp-authorization-patterns)
