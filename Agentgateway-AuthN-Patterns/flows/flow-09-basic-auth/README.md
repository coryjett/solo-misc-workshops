# Flow 09: Basic auth

**Inbound.** Legacy clients send a username and password; the gateway checks them against htpasswd hashes.

## When to use

- Legacy clients that can only send a username and password.

## Sequence

```mermaid
sequenceDiagram
    participant C as Legacy client
    participant GW as agentgateway
    participant B as Backend
    C->>GW: Request + Authorization: Basic user:pass
    GW->>GW: Compare with htpasswd hashes
    alt match
        GW->>B: Request (credential stripped)
        B-->>GW: Response
        GW-->>C: Response
    else no match
        GW-->>C: 401 + WWW-Authenticate
    end
```

Diagram source: [`diagrams/flow-09-basic-auth.mmd`](../../diagrams/flow-09-basic-auth.mmd)

## Config sketch

Source: API reference, not the lab.

```yaml
  traffic:
    basicAuthentication:
      mode: Strict
      realm: internal
      secretRef: { name: basic-auth }   # key .htaccess, one user:hash per line (or inline users: [...])
```

## Gotchas

- Store hashes (bcrypt, MD5, crypt, SHA-1), never raw passwords.
- Exactly one of `users` or `secretRef`.

## Docs

- [Basic auth](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/extauth/basic/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- None in the lab.

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
