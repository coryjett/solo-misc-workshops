# Flow 14: Cloud IAM (AWS, Azure, Google Cloud)

**Outbound.** The gateway authenticates to a cloud service with its own workload identity; no key is stored.

## When to use

- Bedrock, Vertex AI, Azure OpenAI or other cloud APIs.
- AWS signs the request (SigV4); Azure and Google Cloud add a bearer token.
- `entAws` chains several AssumeRole hops, each with its own external ID.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant ID as Cloud identity (IRSA, Pod Identity, managed or workload identity)
    participant API as Cloud API
    C->>GW: Request (caller's own credential)
    GW->>ID: Get short-lived credentials (first request, then cached)
    ID-->>GW: Credentials or token
    GW->>API: Request signed (AWS SigV4) or + Bearer token (Azure, Google)
    API-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-14-cloud-iam.mmd`](../../diagrams/flow-14-cloud-iam.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
  backend:
    auth:
      aws:                         # aws: {} uses the default AWS SDK chain
        assumeRole: { roleArn: "arn:aws:iam::${ACCOUNT_ID}:role/${ROLE}" }
      # azure: { workloadIdentity: {} }    or  managedIdentity, secretRef
      # gcp: {}                            # type AccessToken (default) or IdToken with audience
---
  backend:
    entAws:
      assumeRole:
        chain:
          - roleArn: arn:aws:iam::${HUB_ACCOUNT}:role/hub
          - roleArn: arn:aws:iam::${TARGET_ACCOUNT}:role/bedrock
            externalId: ${EXTERNAL_ID}
```

## Gotchas

- One method per policy: `aws`, `azure` and `gcp` are mutually exclusive with keys and exchanges.
- The first request pays for credential discovery (seconds); results are cached.
- AWS signing runs last, after every policy that changes the request.
- The identity is the gateway's, not the caller's, so the route must not sign for anyone who reaches it (a confused deputy). Authenticate the caller (`jwtAuthentication`), allow only the exact calls the app needs (`authorization` on method, path and query), and scope the gateway's IAM identity to those calls.

## Docs

- [Cloud providers](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/)
- [AWS](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/aws/)
- [AWS role chaining](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/aws-assume-role-chain/)
- [Azure](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/azure/)
- [Google Cloud](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/gcp/)

## Try it

- [Step-by-step example](./example/README.md): needs an AWS, Azure or Google Cloud account; the steps are written from the docs.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
