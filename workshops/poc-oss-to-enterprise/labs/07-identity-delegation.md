# 07 · Identity: delegation, agent identity, and your current service

What a custom identity service does today, what Solo Enterprise does natively, and what stays custom.

**Type:** Tell · **Time:** 45 min (plus 20 min optional demo) · **Proves:** What Enterprise replaces in a custom identity service, and what remains

## Goal

- Map each job of a typical custom identity service to a native option, or mark it as still custom.
- Know the two native delegation models and when each fits:
  - **Entra on-behalf-of** (lab 06): Entra mints the downstream token; it names the user, not the agent.
  - **Solo token service delegation**: the gateway's STS mints a token that names the user and the agent.
- Know what kagent sends to the gateway, and what its agent token does and does not say.
- Leave with a list of open questions for an identity architecture session.

## Before you start

- Labs 04 to 06 done, or read.
- For the optional demo: `DEV_TOKEN` from lab 04, the `enterprise-agentgateway` release in `$AGW_ENT_NS`, and rights to upgrade it. After lab 03, put the demo values in that release's values file in Git instead (see the README).
- Terms:
  - **Subject:** the user the work is for.
  - **Actor:** the agent or service doing the work.
  - **Delegation:** a token that names both, per RFC 8693 (`sub` = user, `act` = actor).
  - **Impersonation:** a token that names only the user.

## A typical custom identity service

Many platforms put a small service between agents and backends. Typically it:

1. Receives a request from an agent platform, with an **actor JWT** for the agent and the user's token.
2. Validates the actor JWT against the agent platform's keys.
3. Looks up or mints an **agent identity** (an app registration, a service principal, or an internal ID).
4. Calls **Entra on-behalf-of** with the user's token to get a token for the backend.
5. Forwards the call, often adding headers that name the agent for the backend's logs.
6. Holds the secrets for all of this, and is on the critical path of every agent call.

The rest of this lab takes those six jobs one by one.

## Native option A: Entra on-behalf-of preset (lab 06)

- The proxy calls Entra's token endpoint with the user's token as the assertion (`jwt-bearer`, `requested_token_use=on_behalf_of`).
- **Entra** mints the downstream token. The downstream trusts Entra, as it does today.
- The token carries the **user** (`oid`, `upn`, `scp`) and the **mid-tier app** (`azp` in v2, `appid` in v1).
- It carries **no `act` claim**. Entra does not implement RFC 8693 token exchange.
- The downstream cannot tell which agent acted. Every agent behind the same mid-tier app looks the same.
- The preset does not validate the user token: keep `jwtAuthentication` on the route.
- Replaces jobs 4 and 6 for Entra-protected backends. Does not replace job 3.

## Native option B: Solo token service delegation

- The STS runs in the Enterprise control plane (port 7777). It accepts RFC 8693 token exchange.
- Input: a **subject token** (the user's Entra token) and an **actor token** (the agent's own token, such as a Kubernetes ServiceAccount token).
- The STS validates both, with configured `subjectValidators` and `actorValidators`.
- The user token must carry `may_act` with `sub` equal to the actor's `sub`. Otherwise the STS refuses.
- Output: a token **issued by the STS**, with `sub` = the user and `act.sub` = the agent.
- Chains nest: exchanging a delegated token again with a second actor puts the earlier actor in `act.act` (verified in the STS source and its end-to-end tests; one docs overview page still says chains do not nest).
- The gateway can request this exchange itself: `backend.auth.oauthTokenExchange.actorToken` with `source`, `tokenType`, and `mayAct: Required`.
- Downstream services must trust the STS issuer, not only Entra. That is the main design cost.
- **CEL can decide on user and agent together** once the inbound token is the delegated one:

```yaml
traffic:
  authorization:
    action: Allow
    policy:
      matchExpressions:
        # The research agent may act, and only for members of the developer group.
        - >-
          has(jwt.act) && jwt.act.sub == 'system:serviceaccount:team-a:research-agent'
          && has(jwt.groups) && '${DEV_GROUP_OBJECT_ID}' in jwt.groups
```

- The gateway cannot decode a second, separate actor header in CEL. The decision needs the single delegated token.
- Replaces jobs 2 and 5 (validation, naming the agent in the token). Job 3 becomes "which actor tokens do you trust".

## What kagent sends

- Per RemoteMCPServer or ModelConfig, kagent sends **either** the user's token **or** the agent's own token. Never both.
  - `tokenPassthrough: true`: the user's token. With token propagation, the Substrate egress proxy injects it; the agent sandbox never holds it.
  - `actorJwt: {audiences: [...], expirationSeconds: 300 to 3600}`: an agent token minted by Substrate. Exclusive with `tokenPassthrough`.
- The agent token (from the API types and source, not from published docs):
  - Issuer `https://idp.ate-system.svc`, signed ES256.
  - `sub` is `actor/<namespace>/session-<id>`.
  - Claim `actor.ate.dev` holds `atespace`, `actorName`, `actorUID`.
  - It names the **namespace and the session, not the agent**. Per-team rules work on the namespace (`atespace`).
- Per-agent identity today (_Unverified_ at the gateway, lab 08 step 10):
  - Ask the kagent controller to resolve the agent (`ResolveAgentIdentity` on port 8083, audience `kagent-agent-info`).
  - Or one ModelConfig per agent with a distinct `actorJwt` audience, matched as `jwt.aud` at the gateway.
- So a kagent agent cannot, on its own, present user plus agent in one token today. Combining them needs the STS exchange above, with a component that holds both tokens.
- `tokenPassthrough` on MCP servers works on the Go `kagent` runtime. The Python runtime and the Claude and Codex harnesses reject it (lab 08 Notes). _Unverified:_ BYO images calling MCP servers with the user's token (lab 09).

## Entra Agent ID

- Microsoft's agent identities in Entra. Check Microsoft's current status and licensing for your tenant.
- **Not supported by Solo products today**: no configuration, no docs. Tracked as a request.
- What that means for a chain that ends in Entra OBO:
  - The final token can name only the user and the mid-tier app. The agent is not in it.
  - An STS delegated token cannot be the OBO assertion: Entra accepts only assertions it issued. _Unverified:_ inferred from how OBO works.
  - So agent attribution lives **at the gateway**: access logs, CEL decisions on the inbound token, and the route or backend the agent was allowed to use. Not in the downstream token.
  - If a backend must see the agent, give it a token it trusts that carries `act` (option B), or a separate mid-tier app per agent class (more app registrations; check in your tenant).

## Platforms with their own identity provider (GitHub and similar)

- An Entra token means nothing to GitHub. OBO does not apply.
- Each such platform needs a **platform app** (GitHub App or OAuth app) and a per-user credential.
- The gateway stores that credential once per user through a connector (the identity service) and injects it on each call.
- The older elicitation flow for this is deprecated in 2026.11.1 in favor of connectors.
- See lab 14.

## Optional demo: delegation with the Solo token service

Shows an Entra user token plus a Kubernetes agent token becoming one delegated token. _Unverified_ with Entra in this form; the Keycloak version is in the docs.

**1. Turn on the STS**

- **Run:**

```bash
helm upgrade enterprise-agentgateway \
  oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts/enterprise-agentgateway \
  --kube-context "$KCTX" -n "$AGW_ENT_NS" --version "$AGW_ENT_VERSION" --reuse-values \
  -f <(envsubst < manifests/07-sts-values.yaml)
kubectl --context "$KCTX" -n "$AGW_ENT_NS" get svc enterprise-agentgateway -o jsonpath='{.spec.ports[*].port}{"\n"}'
```

- **See:**
  - The ports include `7777`.
  - `skipMayActClaimValidation: true` is a demo shortcut. In production the user token must carry `may_act`.

**2. Exchange user token plus agent token**

- **Run:**

```bash
kubectl --context "$KCTX" create namespace team-a --dry-run=client -o yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n team-a create serviceaccount research-agent
AGENT_TOKEN=$(kubectl --context "$KCTX" -n team-a create token research-agent)

kubectl --context "$KCTX" -n "$AGW_ENT_NS" port-forward svc/enterprise-agentgateway 7777:7777 &
sleep 2
STS_RESPONSE=$(curl -s -X POST http://localhost:7777/oauth2/token \
  -H "Authorization: Bearer ${DEV_TOKEN}" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="${DEV_TOKEN}" -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
  -d actor_token="${AGENT_TOKEN}" -d actor_token_type=urn:ietf:params:oauth:token-type:jwt)
jq '{issued_token_type, token_type}' <<<"$STS_RESPONSE"
```

- **See:**
  - `issued_token_type` is `urn:ietf:params:oauth:token-type:jwt`; `token_type` is `N_A` for delegation (RFC 8693).

**3. Look inside**

- **Run:**

```bash
jwt() { jq -rR 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d' <<<"$1"; }
DELEGATED=$(jq -r .access_token <<<"$STS_RESPONSE")
jwt "$DEV_TOKEN" | jq '{iss, sub, oid}'
jwt "$DELEGATED" | jq '{iss, sub, oid, groups, act}'
kill %1
```

- **See:**
  - `iss` is the STS (`enterprise-agentgateway.<ns>.svc.cluster.local:7777`), not Entra.
  - `sub` equals the user's `sub`.
  - `act.sub` is `system:serviceaccount:team-a:research-agent`.
  - `groups` and `oid` appear only if `allowedSubjectClaims` was honored (_Unverified_).
  - That one token can drive the CEL rule above.

## Decision table

| Job of the custom service | What Enterprise replaces | What remains custom | Open questions for the identity architecture session |
|---|---|---|---|
| Validate the user token | `jwtAuthentication` on every route (lab 04) | Nothing | v1 or v2 tokens everywhere? Which app is the single audience? |
| Validate the agent (actor) token | STS `actorValidators` (Kubernetes ServiceAccount, JWKS) | Trust in the agent platform's own issuer, if not Kubernetes | Which issuers may vouch for agents? |
| Mint or look up an agent identity | kagent agent token (namespace and session); STS `act` claim | Per-agent identity names; Entra Agent ID (not supported today) | Is per-team identity enough, or must every agent be distinct? |
| Get a backend token for the user | Entra OBO preset (lab 06) | Backends outside Entra (lab 14 for GitHub) | Which backends accept only Entra tokens? |
| Tell the backend which agent acted | STS delegation with `act` (backend must trust the STS) | Backends that trust only Entra cannot see the agent | Can key backends trust a second issuer? Is gateway-side attribution enough for audit? |
| Decide on user and agent together | CEL on the delegated token | Rules that need data outside the token | Where does `may_act` come from for Entra users? |
| Hold secrets, sit on the call path | Gateway holds the mid-tier credential; no application permissions | Rotation process for that credential | Secret or certificate? Who rotates it? |
| Audit | Gateway access logs with user claims (lab 11) | Joining logs to agent names | Which claim is the audit key: `oid`, `upn`, or both? |

## Check

- You can say, for each of the six jobs of the custom service, whether Enterprise replaces it.
- You can explain why an Entra OBO token never names the agent.
- You can explain why kagent's agent token alone does not identify a single agent.
- Optional demo: the delegated token shows the user in `sub` and the agent in `act.sub`.

## Roll back

```bash
helm upgrade enterprise-agentgateway \
  oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts/enterprise-agentgateway \
  --kube-context "$KCTX" -n "$AGW_ENT_NS" --version "$AGW_ENT_VERSION" --reuse-values \
  --set tokenExchange.enabled=false --set tokenExchange.skipMayActClaimValidation=false
kubectl --context "$KCTX" delete namespace team-a
```

## Notes

- "On-behalf-of" means two different things. Entra OBO: Entra mints a token for another resource, no `act`. RFC 8693 delegation: the STS mints a token with `act`.
- Entra cannot add a nested `may_act` object to user tokens out of the box (check in your tenant: claims mapping and custom claims providers). Plan where `may_act` comes from before choosing option B.
- The STS `subjectValidators` accept a list: Entra and Kubernetes tokens can both be subjects.
- The gateway decides on the token it receives. Whatever identity you want in CEL must be in that one token.
- Keep `oid` as the user key across Entra tokens; `sub` differs per app (check in your tenant).

## References

- Token exchange deployment: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/about/architecture/token-exchange/
- Delegation (STS): https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/delegation/
- About Solo STS token exchange: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/sts/about/
- Microsoft Entra ID (token exchange): https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra/
- JWT authorization: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/authorization/jwt/
- Token propagation (kagent): https://docs.solo.io/kagent/latest/security/token-propagation/
- On-behalf-of token exchange (kagent): https://docs.solo.io/kagent/latest/security/on-behalf-of/
- Authenticate workloads (kagent): https://docs.solo.io/kagent/latest/security/workload-auth/
- Connectors: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/
- RFC 8693, OAuth 2.0 Token Exchange: https://www.rfc-editor.org/rfc/rfc8693
