# Flow 19: Backend mTLS

**Outbound.** The gateway presents a client certificate to the backend.

## When to use

- The upstream requires a client certificate.
- Since v2026.12.0 the certificate can also come from files on the proxy pod (`kind: File`), reloaded on change.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant B as Backend (requires client cert)
    C->>GW: Request
    GW->>B: TLS handshake + gateway client certificate
    B->>B: Verify against its CA
    GW->>B: Request
    B-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-19-backend-mtls.mmd`](../../diagrams/flow-19-backend-mtls.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
  backend:
    tls:
      mtlsCertificateRef: [ { name: backend-client-cert } ]   # tls.crt, tls.key, optional ca.cert
      # or: [ { kind: File, file: { cert: /certs/tls.crt, key: /certs/tls.key, root: /certs/ca.crt } } ]
```

## Gotchas

- `kind: File` paths must be allowed by the gateway's file access settings and mounted with a parameters overlay.
- `caCertificateRefs` cannot be combined with a File certificate; use `file.root`.

## Docs

- [Backend TLS](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backendtls/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
