# Flow 13: Gateway-mediated exchange: where the exchange runs

**Outbound.** Overview: the gateway swaps the caller's token before the backend, either at the built-in Solo STS or at an external authorization server.

## When to use

- Choosing between the exchange flows. The client never calls the exchange itself in either variant.
- **Built-in Solo STS:** the STS signs its own token; backends you own trust one issuer. See [Flow 02b](../flow-02b-obo-impersonation/).
- **External authorization server:** your IdP issues the backend token (generic, Entra, Okta, Google, Cross App Access). See Flows [15](../flow-15-oauth-token-exchange/), [16](../flow-16-okta-google-presets/), [17](../flow-17-entra-obo/) and [22](../flow-22-cross-app-access/).
- **Identity service:** per-user SaaS credentials. See [Flow 03](../flow-03-connectors/).

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant X as Solo STS or external authorization server
    participant B as Backend
    C->>GW: Request + Bearer user JWT
    GW->>GW: jwtAuthentication (preserveToken: true)
    alt Built-in Solo STS (backend.tokenExchange)
        GW->>X: RFC 8693 exchange at the controller :7777
        X-->>GW: STS-signed JWT (sub = user)
    else External server (backend.auth.oauthTokenExchange or entTokenExchange)
        GW->>X: RFC 8693 or RFC 7523 at your IdP
        X-->>GW: IdP-signed token for the backend
    end
    GW->>B: Request + Bearer exchanged token
    B-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-13-gateway-mediated-exchange.mmd`](../../diagrams/flow-13-gateway-mediated-exchange.mmd)

## Config sketch

Source: Lab (`gateway/23-obo.yaml`) for the first block; API reference for the second.

```yaml
# Built-in STS
  backend:
    tokenExchange:
      mode: ExchangeOnly
---
# External authorization server
  backend:
    auth:
      oauthTokenExchange:
        url: https://idp.example.com/oauth2/token
        audiences: [ downstream-api ]
        clientAuth: { clientId: agentgateway, secretRef: { name: idp-client } }
```

## Gotchas

- Gateway-mediated exchange is impersonation: the gateway never sends an actor token to the Solo STS, so there is no `act` claim. For user plus agent, see [Flow 02a](../flow-02a-obo-delegation/), or `actorToken` on `oauthTokenExchange` with an external server.
- Neither variant validates the incoming token; keep `jwtAuthentication` with `preserveToken: true`.
- Only one auth method per policy level: `auth`, `tokenExchange`, `entTokenExchange`, `entConnector` and `workloadIdentity` are mutually exclusive.

## Docs

- [Token exchange](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/)
- [About Solo STS token exchange](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/about/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- [G4 Token flow: on-behalf-of](../../../workshops/agentic-platform-demo/modules/G4-token-flow-obo.md)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
