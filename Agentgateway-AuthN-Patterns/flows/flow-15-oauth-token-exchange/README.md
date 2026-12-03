# Flow 15: Token exchange at your IdP (RFC 8693 or JWT bearer)

**Outbound.** The gateway exchanges the incoming token at an authorization server you choose and forwards the result.

## When to use

- One authorization server (Keycloak, Okta, Auth0, ZITADEL) can issue the backend token from the incoming one.
- `grantType: TokenExchange` (RFC 8693, default) or `JwtBearer` (RFC 7523).

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant AS as Authorization server
    participant B as Backend
    C->>GW: Request + Bearer user token
    GW->>GW: jwtAuthentication (preserveToken: true)
    GW->>AS: POST token: subject_token (or assertion), audience, scope, client auth
    AS-->>GW: Backend token
    GW->>B: Request + Bearer backend token
    B-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-15-oauth-token-exchange.mmd`](../../diagrams/flow-15-oauth-token-exchange.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
  backend:
    auth:
      oauthTokenExchange:
        backendRef: { name: idp, port: 443 }    # or url: https://idp.example.com/oauth2/token
        path: /oauth2/token
        grantType: TokenExchange                # or JwtBearer
        audiences: [ downstream-api ]
        scopes: [ read ]
        clientAuth:
          clientId: agentgateway
          secretRef: { name: idp-client }       # key clientSecret; method ClientSecretBasic, ClientSecretPost or PrivateKeyJwt
        # actorToken: { source: { header: { name: x-agent-token } }, tokenType: Jwt, mayAct: Required }
```

## Gotchas

- The exchange does not validate the incoming token. Keep `jwtAuthentication` with `preserveToken: true`, or every request fails with 400 `invalid request`.
- The only local check: a JWT with `exp` in the past gets 401 without calling the server.
- `actorToken` and `requestedTokenType` are TokenExchange only.
- Results are cached in memory (8192 entries by default).

## Docs

- [Token exchange](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/)
- [Standard token exchange](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/standard/)
- [JWT bearer](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/jwt-bearer/)
- [Token exchange for MCP servers](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/mcp/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
