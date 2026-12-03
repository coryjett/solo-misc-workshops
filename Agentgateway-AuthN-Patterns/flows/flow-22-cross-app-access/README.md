# Flow 22: Cross App Access (ID-JAG, draft spec)

**Outbound.** The gateway gets an identity assertion from the user's IdP, then trades it at the resource's authorization server.

## When to use

- The IdP that signed the user in and the authorization server that guards the resource are different parties, such as another organization's API.
- Based on an IETF draft. Both servers must support ID-JAG.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant IdP as User's IdP
    participant RAS as Resource authorization server
    participant API as Resource API
    C->>GW: Request + Bearer ID token
    GW->>IdP: RFC 8693 exchange, requested type ID-JAG, audience = RAS
    IdP-->>GW: ID-JAG
    GW->>RAS: RFC 7523 jwt-bearer with the ID-JAG
    RAS-->>GW: Access token
    GW->>API: Request + Bearer access token
    API-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-22-cross-app-access.mmd`](../../diagrams/flow-22-cross-app-access.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
  backend:
    auth:
      crossAppAccess:
        identityProvider:
          url: https://idp.example.com/oauth2/token
          clientAuth: { clientId: agentgateway, secretRef: { name: idp-client } }
        resourceAuthorizationServer:
          url: https://auth.partner.example.com/oauth2/token
          clientAuth: { clientId: agentgateway-at-partner, secretRef: { name: partner-client } }
        audience: https://auth.partner.example.com
        scopes: [ read ]
```

## Gotchas

- The subject defaults to an OIDC ID token from `Authorization: Bearer`; set `subjectToken` for other sources or types.
- `backend.entCrossAppAccess` adds SAML 2.0 subjects (with `bootstrapScopes`).
- The docs demo needs an experimental Keycloak feature; check your IdP's support.

## Docs

- [Cross App Access](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/cross-app-access/)

## Try it

- [Step-by-step example](./example/README.md): needs an identity provider that supports Cross App Access; the steps are written from the docs.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
