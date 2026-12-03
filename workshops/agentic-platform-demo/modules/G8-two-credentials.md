# G8 · Two credentials on one MCP route: a user token and a workload token

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G7](G7-mcp-tool-rate-limits.md) · Next: [A1](A1-a2a-who-calls-whom.md)
<!-- nav:end -->

**Area:** MCP · **Time:** 5 min

## Framing

- Some tool backends must know two things on every call: which person is asking, and which approved workload is asking for them.
- Two tokens from two issuers usually means custom checks in every server, and a user token checked only by its signature stays valid after the user signs out.
- Next: one MCP route that needs both, checks the user live with the IdP, passes the user on and drops the workload token.

**Proves:** One MCP route requires two credentials at once: a user token checked by introspection with the IdP on every call, and a signed workload JWT in its own header. Either one alone is refused (401 or 403). With both, the backend sees the user, set by the gateway, but never the workload token, and a signed-out user is refused on the very next call.

- The user token goes to the gateway's ext-auth service, which asks Keycloak whether it is still active; the user's name and groups come back from that answer.
- The workload JWT is checked locally against the workload identity provider's public keys, then removed.

**Needs:** [S0](S0-preflight.md). Uses its own route localhost:8081/dual/mcp (same three systems, team rules, guardrails and On-Behalf-Of as /mcp) so no other module is affected. The stand-in workload identity provider is a signing key the lab makes at setup (`tools/g8-dual/keys.sh`, kept in `.secrets/`); `tools/g8-dual/g8.py` signs a 10-minute workload JWT for `report-builder` on each call. Keycloak client `g8-introspect` does the introspection.

## Steps

**1. Open the two-credential route**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
render gateway/54-dual-credential.yaml | kubectl --context $KCTX apply -f -
./tools/g8-dual/g8.py both list
```
- **See:** `unchanged` (the lab applies this file at setup; `created` after a Cleanup), then `sending: user token (eng-dev), workload token (report-builder, in x-workload-token)` and eng-dev's usual 6 tools.

**2. One credential is not enough**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./tools/g8-dual/g8.py none list       # refused (401)
./tools/g8-dual/g8.py user list       # refused: no workload token (401)
./tools/g8-dual/g8.py workload list   # refused: no user token (403)
./tools/g8-dual/g8.py swapped list    # refused: the workload JWT in the wrong header (401)
```
- **See:** `HTTP 401`, `HTTP 401`, `HTTP 403: authorization failed`, `HTTP 401`. A valid user alone, a valid workload alone, or the workload token passed off as the user's: none gets in.
- 401 is the workload check (it runs first); 403 is ext-auth refusing a missing or inactive user token.

**3. Both: the backend sees the user, not the workload token**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./tools/g8-dual/g8.py both call records_whoami '{}'
G8_FORGE_USER=admin ./tools/g8-dual/g8.py both call records_whoami '{}'
```
- **See:** `Records system sees caller: eng-dev (sub ...); token issued by enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777`, then `x-user-id header: eng-dev` and `workload token header: not received`.
- The gateway set x-user-id from the introspection answer, swapped the user's token for an On-Behalf-Of token, and removed the workload token.
- The second call also sends `x-user-id: admin`: the backend still sees `x-user-id header: eng-dev`. A client cannot choose its own identity.

**4. Same rules as /mcp**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
G8_USER=sales-dev ./tools/g8-dual/g8.py both list
./tools/g8-dual/g8.py both call records_lookup_customer '{"customer_id":"C-1001"}'
```
- **See:** sales-dev gets 4 tools (no records), as on /mcp. eng-dev's lookup comes back with DOB and phone redacted.
- Team rules read the groups from the introspection answer: on this route the JWT the gateway checked is the workload's.

**5. Sign out: refused at once**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./tools/g8-dual/g8.py login eng-dev
./tools/g8-dual/g8.py both call records_whoami '{}'
./tools/g8-dual/g8.py logout
./tools/g8-dual/g8.py both call records_whoami '{}'   # refused: token revoked (403)
G8_URL=$GW_URL/mcp ./tools/g8-dual/g8.py user call records_whoami '{}'
```
- **See:** the session's token works, then after sign-out the same unexpired token gets `HTTP 403: authorization failed` on /dual/mcp. On /mcp, which checks the signature only, it still answers.
- Introspection asks Keycloak on every call (no cache here), so revocation is immediate; a signature check trusts the token until it expires.

**6. The config**

- **Go to:** your editor: `gateway/54-dual-credential.yaml`.
- **Point:** policy `g8-dual-workload-jwt` (`jwtAuthentication` with `location.header.name: x-workload-token`, the workload JWKS inline), policy `g8-dual-user-introspection` (`entExtAuth` to AuthConfig `g8-user-introspection`, a `Require` rule that refuses any request whose introspection answer has no user name, and the x-user-id header set from that name only), both on the `/dual/mcp` route.
- **See:** two credentials, two checks, one route. The team rules, guardrails and On-Behalf-Of are copies of /mcp's.

## Say

- Two questions on every call: who is the person, and is this an approved workload acting for them.
- The user token is checked with the IdP each time, so sign-out or revocation takes effect on the next call; it works the same for opaque tokens.
- The workload token is checked locally from its issuer's public keys, with no call per request.
- The backend gets the user (a header the gateway sets, and an On-Behalf-Of token) and never the workload credential or the user's own token.
- The second credential adds a check: the team rules, guardrails and On-Behalf-Of are the same as on /mcp.

## Don't claim

- That ext-auth sets x-user-id: the gateway sets it from the introspection answer; the ext-auth service sets no user header by default.
- A 401 for every refusal: a missing or revoked user token is ext-auth's 403; only the workload check answers 401.
- That the workload token is checked with its issuer on each call: it is checked against a JWKS inlined in the policy; to cut a workload off, rotate the key or keep its tokens short.
- That the stand-in provider is a workload identity product: it is a key the lab made. Any issuer that publishes a JWKS plugs in the same way (`jwks.remote` in production).
- Free introspection: with no cache, every request is one call to the IdP. `cacheTimeout` trades freshness for load.
- That the access log names the user on this route: the lab's log reads the user from the checked JWT, which here is the workload's.
- That /mcp revokes signed-out users: it trusts a valid signature until expiry (8 hours in this realm).

## Cleanup

```bash
./tools/g8-dual/g8.py forget
kubectl --context $KCTX -n agentgateway-system delete enterpriseagentgatewaypolicy g8-dual-workload-jwt g8-dual-user-introspection g8-dual-authz g8-dual-guardrails g8-dual-obo --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete httproute g8-dual-mcp --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete enterpriseagentgatewaybackend g8-dual-mcp --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete authconfigs.extauth.solo.io g8-user-introspection --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete secret g8-introspect-secret --ignore-not-found
```

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G7](G7-mcp-tool-rate-limits.md) · Next: [A1](A1-a2a-who-calls-whom.md)
<!-- nav:end -->
