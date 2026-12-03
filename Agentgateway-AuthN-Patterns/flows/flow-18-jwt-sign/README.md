# Flow 18: Signed per-request JWT

**Outbound.** The gateway signs a short-lived JWT with its own key on every request.

## When to use

- The upstream requires keypair JWTs per request (for example some data platform SQL APIs) rather than a static credential.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant API as Upstream API
    C->>GW: Request
    GW->>GW: Sign JWT (static claims, iat, exp = now + ttl) with signingKeyRef
    GW->>API: Request + Bearer signed JWT
    API->>API: Verify with the registered public key
    API-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-18-jwt-sign.mmd`](../../diagrams/flow-18-jwt-sign.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
  backend:
    auth:
      jwtSign:
        signingKeyRef: { name: upstream-signing-key }   # Secret key signingKey, PEM RSA or EC
        alg: RS256
        claims: { iss: agentgateway, sub: svc-user, aud: upstream-api }
        ttl: 300s
```

## Gotchas

- `iat`, `exp` and `nbf` are reserved for the signer.
- Same token for every caller: this is a shared credential, like a static key.

## Docs

- [Signed JWT](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/jwt-sign/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
