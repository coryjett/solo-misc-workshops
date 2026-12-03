# Flow 16: Okta and Google token exchange presets

**Outbound.** The gateway exchanges the user's token at Okta or at Google STS using a provider preset.

## When to use

- **Okta:** the IdP is Okta (custom authorization server) and the backend needs a token for its own audience and scopes. Okta's result names the user in `sub` and the gateway's service app in `act`.
- **Google:** Google Cloud APIs should authorize the federated end user through Workload Identity Federation, so IAM and audit logs show the user. No service account key on the gateway or the client.
- Both presets do what the generic `oauthTokenExchange` ([Flow 15](../flow-15-oauth-token-exchange/)) does, with the provider details filled in.

## Sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant GW as agentgateway
    participant P as Okta or Google STS
    participant B as Backend or Google Cloud API
    C->>GW: Request + Bearer user token
    GW->>GW: jwtAuthentication (preserveToken: true)
    alt Okta preset
        GW->>P: RFC 8693 exchange at the custom authorization server (audience or scopes, client secret)
        P-->>GW: Token (sub = user, act = gateway app)
    else Google preset
        GW->>P: RFC 8693 exchange at sts.googleapis.com (audience = workload identity provider)
        P-->>GW: Google access token for the federated user
    end
    GW->>B: Request + Bearer new token
    B-->>C: Response (via gateway)
```

Diagram source: [`diagrams/flow-16-okta-google-presets.mmd`](../../diagrams/flow-16-okta-google-presets.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
  backend:
    entTokenExchange:
      okta:
        authServerId: ${AUTH_SERVER_ID}           # omit for the org authorization server
        audience: api://backend                   # audience or scopes required
        scopes: [ read ]
        clientAuth:
          clientId: ${OKTA_SERVICE_APP_ID}
          secretRef: { name: okta-client }        # key clientSecret
          authMethod: ClientSecretBasic           # or ClientSecretPost
        backendRef: { name: okta, port: 443 }
---
  backend:
    entTokenExchange:
      google:
        audience: //iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL}/providers/${PROVIDER}
        scopes: [ https://www.googleapis.com/auth/cloud-platform ]
        backendRef: { name: google-sts, port: 443 }   # host sts.googleapis.com
```

## Gotchas

- Okta: the incoming token must be an Okta access token from the authorization server the service app trusts.
- Google: the IdP must be a provider in the workload identity pool, and IAM must grant the federated principal. Google STS returns Google-scoped tokens only.
- Google `subjectTokenType` defaults to Jwt. `entTokenExchange` takes exactly one of `okta`, `google`, `solo` or `entra`.

## Docs

- [Okta](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/okta/)
- [Google Cloud](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/google/)
- [Identity providers](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/idps/)

## Try it

- [Step-by-step example](./example/README.md): needs an Okta tenant or a Google Cloud project; the steps are written from the docs.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
