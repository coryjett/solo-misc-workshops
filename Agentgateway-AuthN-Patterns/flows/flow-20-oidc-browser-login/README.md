# Flow 20: OIDC browser login (authorization code)

**Inbound.** The gateway's ext auth service redirects a browser to the IdP, completes the code flow and keeps a session.

## When to use

- People in a browser (web UIs, portals) with no token of their own.
- You want the gateway, not the app, to own the login and session.

## Sequence

```mermaid
sequenceDiagram
    participant U as Browser
    participant GW as agentgateway
    participant EA as Solo ext auth service
    participant IdP as Identity provider
    participant B as Backend
    U->>GW: GET /app (no session)
    GW->>EA: entExtAuth check
    EA-->>U: 302 to IdP /authorize
    U->>IdP: Log in
    IdP-->>U: 302 to callbackPath with code
    U->>GW: GET callback?code=...
    GW->>EA: entExtAuth check
    EA->>IdP: Exchange code for tokens
    IdP-->>EA: ID token + access token
    EA-->>U: Set session cookie, 302 to /app
    U->>GW: GET /app + cookie
    GW->>EA: Check session (Redis)
    EA-->>GW: Allow (+ ID token header if configured)
    GW->>B: Request
    B-->>U: Response (via gateway)
```

Diagram source: [`diagrams/flow-20-oidc-browser-login.mmd`](../../diagrams/flow-20-oidc-browser-login.mmd)

## Config sketch

Source: Docs (Authorization code), not the lab; AuthConfig fields follow the Solo ext auth API.

```yaml
apiVersion: extauth.solo.io/v1
kind: AuthConfig
spec:
  configs:
    - oauth2:
        oidcAuthorizationCode:       # appUrl, callbackPath, clientId, clientSecretRef, issuerUrl,
          ...                        # session (cookie in Redis), headers.idTokenHeader; see the docs
---
  traffic:
    entExtAuth:
      authConfigRef: { name: oidc-login }
```

## Gotchas

- The AuthConfig CRD ships with an open schema; field errors show up in the AuthConfig status, not at apply time.
- Sessions live in the ext auth service's Redis (extCache by default).
- Using the forwarded ID token for an outbound exchange is _Unverified_.

## Docs

- [About OAuth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/about/)
- [Authorization code](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/oauth/authorization-code/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
