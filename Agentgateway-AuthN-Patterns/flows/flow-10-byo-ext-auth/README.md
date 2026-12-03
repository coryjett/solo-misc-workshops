# Flow 10: Your own ext_authz service

**Inbound.** Every request goes to your decision service (Envoy ext_authz, gRPC or HTTP), which answers allow or deny.

## When to use

- Your own logic decides: OPA, Cedar, an entitlement service.
- For Solo's ext auth service (OIDC, introspection, OPA), see Flows 20 and 21.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant Z as Your ext_authz service
    participant B as Backend
    C->>GW: Request
    GW->>Z: Check (headers, optional body)
    alt allow
        Z-->>GW: OK (+ headers to add)
        GW->>B: Request
        B-->>GW: Response
        GW-->>C: Response
    else deny
        Z-->>GW: Denied
        GW-->>C: 403
    end
```

Diagram source: [`diagrams/flow-10-byo-ext-auth.mmd`](../../diagrams/flow-10-byo-ext-auth.mmd)

## Config sketch

Source: Lab: `workshops/agentic-platform-demo/gateway/48-ext-authz.yaml`.

```yaml
  traffic:
    extAuth:
      backendRef: { name: x2-opa, port: 9191 }
      grpc: {}
      forwardBody: { maxSize: 8192 }
      failureMode: FailClosed      # deny if the decision service is down
```

## Gotchas

- ext_authz decides allow or deny. It gives the gateway no user token: add JWT authentication if an outbound step needs one.
- `failureMode` defaults matter: choose `FailClosed` for security decisions.
- Never decide on a header the client can set (`x-role: admin` is not an identity). Put `jwtAuthentication` on the same route: it runs before ext_authz, and with no `grpc.requestMetadata` set the gateway sends the verified claims to the service in `metadata_context.filter_metadata["envoy.filters.http.jwt_authn"].jwt_payload` (in OPA's Envoy plugin input: `input.attributes.metadataContext.filterMetadata`, camelCase).
- Match paths exactly or with a trailing slash, never with a bare prefix (`startswith(path, "/public")` also matches `/publicX`), strip the query, and refuse dot segments.

## Docs

- [BYO ext auth service](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/byo-ext-auth-service/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- [X2 OPA over ext_authz](../../../workshops/agentic-platform-demo/modules/X2-ext-authz-policy-engine.md)
- X3 Cedar as the policy engine (on a branch, not yet in the modules index)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
