# Flow 02a: STS token exchange: delegation

**Outbound.** Your agent exchanges the user's token plus its own at the Solo STS; the gateway validates the delegated token that names both.

## When to use

- Policy and audit must see the user (`sub`) and the agent (`act`).
- Only agents the user's token allows (`may_act`) may act for that user.

## Sequence

```mermaid
sequenceDiagram
    participant U as User
    participant A as Agent (service account)
    participant STS as Solo STS (controller :7777)
    participant GW as agentgateway
    participant M as MCP server
    U->>A: Request + user JWT (with may_act naming the agent)
    A->>STS: RFC 8693 exchange: subject = user JWT, actor = SA token
    STS->>STS: Validate subject (JWKS) and actor (Kubernetes), check may_act
    STS-->>A: Delegated JWT (sub = user, act.sub = agent)
    A->>GW: Request + Bearer delegated JWT
    GW->>GW: jwtAuthentication trusts the STS issuer
    GW->>GW: authorization on jwt.act.sub and user claims
    GW->>M: Request
    M-->>A: Result (via gateway)
```

Diagram source: [`diagrams/flow-02a-obo-delegation.mmd`](../../diagrams/flow-02a-obo-delegation.mmd)

## Config sketch

Source: Lab: `workshops/agentic-platform-demo/gateway/51-delegation.yaml` (G9 branch), trimmed.

```yaml
# Helm values: tokenExchange.enabled, issuer, subject and actor validators (actor: k8s)
  traffic:
    jwtAuthentication:
      mode: Strict
      providers:
        - issuer: enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777   # the STS
          audiences: [ agentgateway ]
          jwks: { remote: { backendRef: { name: enterprise-agentgateway, namespace: agentgateway-system, port: 7777 }, jwksPath: /.well-known/jwks.json } }
    authorization:
      action: Allow
      policy:
        matchExpressions: [ "has(jwt.act) && jwt.act.sub == 'system:serviceaccount:${TOOLS_NS}:research-agent'" ]
```

## Gotchas

- The gateway does not perform delegation. `backend.tokenExchange` never sends an actor token, so it gives impersonation.
- The STS checks `may_act` on the first hop unless validation is switched off in the Helm values.
- An off-the-shelf MCP client will not call the STS; you need an agent you control.
- For delegation at an external IdP from the gateway, see `actorToken` in [Flow 15](../flow-15-oauth-token-exchange/).

## Docs

- [Delegation](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/delegation/)
- [About Solo STS token exchange](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/token-exchange/sts/about/)

## Try it

- [Step-by-step example](./example/README.md): runs on a local kind cluster with Keycloak and agentgateway Enterprise.
- `example/setup.sh` runs the same steps and ends with PASS or FAIL checks.

## Lab module

- G9 Delegation: the user and the agent in one token (on a branch, not yet in the modules index)

Back to the [AuthN patterns guide](../../README.md) · [Auth picker](../../index.html)
