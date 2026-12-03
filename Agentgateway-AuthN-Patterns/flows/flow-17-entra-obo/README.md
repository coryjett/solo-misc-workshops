# Flow 17: Entra on-behalf-of preset

**Outbound.** The gateway exchanges the user's Entra token at Entra ID for a token for the downstream API.

## When to use

- The IdP is Entra ID and a downstream API (Microsoft Graph, Azure AI Foundry, your own) needs an Entra token for its own audience.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant E as Entra ID
    participant API as Downstream API
    C->>GW: Request + Entra token (aud = mid-tier app)
    GW->>GW: jwtAuthentication (preserveToken: true)
    GW->>E: POST /{tenantId}/oauth2/v2.0/token (jwt-bearer, on_behalf_of, client auth, scopes)
    E-->>GW: Token for the downstream API
    GW->>API: Request + Bearer OBO token
    API-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-17-entra-obo.mmd`](../../diagrams/flow-17-entra-obo.mmd)

## Config sketch

Source: Docs and API reference, not the lab.

```yaml
  backend:
    entTokenExchange:
      entra:
        tenantId: "${TENANT_ID}"                       # a GUID
        scopes: [ "api://${DOWNSTREAM_APP_ID}/access_as_user" ]
        clientAuth:
          clientId: "${MIDTIER_CLIENT_ID}"            # must equal the aud of the incoming user token
          clientSecretRef: { name: entra-obo-client-secret, key: client_secret }
          # or certificateKeyPairRef: { name: entra-obo-cert }   # tls.key and tls.crt
        backendRef: { group: agentgateway.dev, kind: AgentgatewayBackend, name: entra-login }
```

## Gotchas

- `backend.tokenExchange.entra` is deprecated (it ran through the STS); the preset runs in the proxy.
- `tenantId` must be a GUID, not a domain or `common`. Public Entra cloud only.
- Most `invalid_grant` errors: the incoming `aud` does not match `clientAuth.clientId`, or consent is missing.

## Docs

- [Microsoft Entra ID](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/entra/)
- [Azure AI Foundry](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/entra-foundry/)

## Try it

- [Step-by-step example](./example/README.md): needs a Microsoft Entra ID tenant; the steps are written from the docs.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
