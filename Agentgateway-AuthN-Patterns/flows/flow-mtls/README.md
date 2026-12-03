# Flow mTLS: Client certificates (mTLS listener)

**Inbound.** Workloads present a client certificate at the listener; the gateway validates it against a CA bundle.

## When to use

- Workloads that already have certificates, or partners that authenticate with mTLS.

## Sequence

```mermaid
sequenceDiagram
    participant W as Workload
    participant GW as agentgateway listener
    participant B as Backend
    W->>GW: TLS handshake + client certificate
    GW->>GW: Validate against caCertificateRefs
    alt valid (or AllowInsecureFallback)
        W->>GW: HTTP request
        GW->>B: Request
        B-->>GW: Response
        GW-->>W: Response
    else invalid
        GW--xW: Handshake fails
    end
```

Diagram source: [`diagrams/flow-mtls.mmd`](../../diagrams/flow-mtls.mmd)

## Config sketch

Source: Docs, not the lab.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
spec:
  tls:
    frontend:
      default:
        validation:
          mode: AllowValidOnly          # or AllowInsecureFallback
          caCertificateRefs: [ { kind: ConfigMap, name: client-ca } ]
```

## Gotchas

- Needs Gateway API 1.5 or later. On 1.4 install the experimental channel instead.
- `perPort` overrides the default per HTTPS port.
- A ClusterTrustBundle CA source is experimental.
- A certificate is not a user token, so user-token exchanges do not apply.

## Docs

- [Mutual TLS listeners](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/setup/listeners/mtls/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
