# G9 · Delegation: the user and the agent in one token

<!-- nav:start -->
[All modules](README.md) · [Identity](README.md#identity) · Previous: [G8](G8-two-credentials.md) · Next: [A1](A1-a2a-who-calls-whom.md)
<!-- nav:end -->

**Area:** Identity · **Time:** 6 min

## Framing

- An agent that works for a person has two identities: who asked, and which agent is doing the work.
- Pass only the user's token and the agent is invisible; give the agent its own token and the user is. Either way, policy cannot tell "eng-dev through the research agent" from "eng-dev through anything".
- Next: the gateway's token service puts both in one signed token, and the gateway allows a call only when the user and the agent both match.

**Proves:** The gateway's token service issues one delegated token that names the user (`sub`) and the agent (`act`), only for an agent the user's IdP groups allow (`may_act`), and the gateway admits a tool call only when the user's team and the agent both match. The user may come from a second IdP the token service trusts, with authorization scoped to that IdP: its users act only through their own agent, its group claims never count as the lab's, and a token from an issuer the token service does not list is refused.


**Needs:** [S0](S0-preflight.md). Same three systems as [G1](G1-mcp-per-team-tools.md) at a separate path, localhost:8081/delegated/mcp; /mcp is untouched. Step 6 signs in at two more Keycloak realms (`partner-idp`, trusted; `untrusted-idp`, not). A lab built before G9 or before step 6 needs `./scripts/01-keycloak.sh`, `./scripts/02-tools.sh`, `./scripts/03-agentgateway.sh` and `./scripts/04-gateway-config.sh` once.

## Steps

**1. The agent gets a token for eng-dev**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
export MCP_URL=$GW_URL/delegated/mcp
./modules/files/g9-delegation.sh eng-dev research-agent
```
- **See:** three tokens as claims. The user token's `may_act` names `system:serviceaccount:demo-tools:research-agent`: Keycloak adds it because eng-dev is in team-engineering. The delegated token: `iss` the gateway's token service (`...:7777`), `sub` eng-dev, `act` the research agent, `groups` eng-dev's teams. The script plays the agent: it swapped the user's token and its own for one token (RFC 8693).

**2. The agent calls a tool for eng-dev**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py @.secrets/g9.jwt call records_lookup_customer '{"customer_id":"C-1001"}'
./scripts/mcp.py @.secrets/g9.jwt call records_whoami '{}'
```
- **See:** the customer, with `[DOB REDACTED]` and `[PHONE REDACTED]`, then `Records system sees caller: eng-dev`. The same team rules and masking as /mcp apply; the backend gets a token for eng-dev from the gateway, never the agent's.

**3. The user alone, or a token for another API, is refused**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call records_whoami '{}'   # refused: 403, eng-dev's own token names no agent
./modules/files/g9-delegation.sh eng-dev research-agent --aud billing-api
./scripts/mcp.py @.secrets/g9.jwt call records_whoami '{}'   # refused: 401, the token was minted for another API
```
- **See:** `HTTP 403` for eng-dev's own token: it is a valid sign-in, but it names no agent. Then `HTTP 401` for a delegated token with `aud billing-api`: this route accepts only tokens minted for it.

**4. No delegation, no token**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./modules/files/g9-delegation.sh sales-dev research-agent   # refused by the token service: sales-dev's token has no may_act
./modules/files/g9-delegation.sh eng-dev ops-agent   # refused by the token service: ops-agent is not in may_act
```
- **See:** `may_act (none)` for sales-dev and `STS refused: ... subject token does not contain may_act claim`, then `actor subject system:serviceaccount:demo-tools:ops-agent does not match may_act claim`. The token service refuses before any call is made: an agent cannot act for a user who did not name it.

**5. The rule**

- **Go to:** your editor: `gateway/51-delegation.yaml`.
- **Point:** `g9-delegated-user-and-agent`: `has(jwt.act) && jwt.act.sub == '...:research-agent' && 'team-engineering' in jwt.groups`.
- **See:** the user's team and the acting agent in one expression, on one verified token. The same file keeps the team rules, masking and On-Behalf-Of of /mcp.

**6. A user from a second IdP**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./modules/files/g9-delegation.sh partner-dev partner-agent --idp partner-idp
./scripts/mcp.py @.secrets/g9.jwt call records_whoami '{}'
./modules/files/g9-delegation.sh partner-spoof partner-agent --idp partner-idp
./scripts/mcp.py @.secrets/g9.jwt call records_whoami '{}'   # refused: 403, team-engineering claimed by the second IdP
./modules/files/g9-delegation.sh partner-dev partner-agent --idp untrusted-idp   # refused by the token service: issuer not trusted
```
- **See:** the user token's `iss` is the `partner-idp` realm, `groups` `partner-engineering`, `may_act` the partner agent; the delegated token has `sub` partner-dev and `act` partner-agent, and the records system sees `partner-dev`. Then partner-spoof, whose IdP put it in a group named `team-engineering`: the token service passes the claim on, and the gateway answers `HTTP 403`, because lab groups count only through research-agent. Last, the same user from `untrusted-idp`: `STS refused: invalid_grant: invalid subject token: no key found for kid`.
- **Point:** `config/helm-values.yaml`, `tokenExchange.subjectValidators`: one entry per trusted IdP, each with its issuer and its keys. Then `gateway/51-delegation.yaml`: every rule that reads `jwt.groups` also names its agent.

## Say

- Delegation, not impersonation: the token says who the work is for (`sub`) and which agent does it (`act`), separately.
- `may_act` is the user side of the deal: the IdP puts it in the user's token, and the gateway's token service enforces it.
- The agent proves itself with its own platform identity, a Kubernetes ServiceAccount here; the token service validates it. Whoever can mint that ServiceAccount's token can act as the agent, so Kubernetes RBAC on `serviceaccounts/token` in the agent's namespace is part of the design.
- The user side is scoped too: `may_act` comes from group membership in the IdP (team-engineering here), so a user outside it cannot delegate at all.
- The rule is one line of CEL: change the team or the agent there, nowhere else.
- More than one IdP: the token service accepts user tokens from each issuer it lists, and only those. The route still accepts only the token service's tokens and the lab IdP's, so a second IdP's user gets in through delegation, with `may_act`, or not at all.
- Federating a second IdP means trusting its claims: whoever runs it can put any group name in a token. So authorization is scoped per IdP. Here the scope rides on the agent, which no IdP can mint: lab groups count only through research-agent, `partner-*` groups only through partner-agent, records only.

## Don't claim

- That Keycloak asks the user for consent here: a group attribute mapped to `may_act` stands in for a consent step or an IdP policy.
- That the lab locks down who may mint agent tokens: the script uses the presenter's cluster-admin `kubectl create token`; in production only the agent's workload (or its deployer) should hold `create` on `serviceaccounts/token`.
- That the password sign-in is the real pattern: research-assistant is a confidential client, and the password grant stands in for its browser sign-in, as everywhere in this lab.
- That a kagent agent does this: the agent here is a ServiceAccount played by a script; kagent agents call the gateway with the user's token ([K2](K2-kagent-same-agent-different-user.md)).
- That the backend sees the agent: this route's On-Behalf-Of, as on /mcp, gives the backend a token for the user only.
- Chains of agents (one agent delegating to the next): the token service nests `act` per hop, but this module shows one hop.
- That the second IdP is another product: both are Keycloak realms here; any OIDC IdP with a JWKS endpoint fits the same list.
- That the delegated token records which IdP the user came from: it carries `sub` and the allowed claims (`groups`), not the original issuer. That is why the per-IdP scope is bound to the agent.
- That binding to the agent closes every gap: it holds only while research-agent serves lab users alone. An agent that exchanges any token it is handed would carry a second IdP's claims into the lab's rules.

## Cleanup

```bash
rm -f .secrets/g9.jwt
unset MCP_URL
```

<!-- nav:start -->
[All modules](README.md) · [Identity](README.md#identity) · Previous: [G8](G8-two-credentials.md) · Next: [A1](A1-a2a-who-calls-whom.md)
<!-- nav:end -->
