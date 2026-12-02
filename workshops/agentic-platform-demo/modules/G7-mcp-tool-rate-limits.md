# G7 · Rate-limit one tool, not the endpoint

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G6](G6-mcp-guardrail-service.md) · Next: [A1](A1-a2a-who-calls-whom.md)
<!-- nav:end -->

**Area:** MCP · **Time:** 4 min

## Framing

- One agent hammering one expensive tool can starve every other caller of the shared endpoint.
- A single limit on the whole endpoint punishes every tool and every team for one noisy caller.
- Next: a limit on one tool, in layers (per user and per group), while the rest of the endpoint keeps working.

**Proves:** A rate limit on one MCP tool, per user and per group at once, keyed on the verified identity. Other tools on the same endpoint are never counted.

- The gateway reads the tool name from the JSON-RPC body with CEL; the limits live in the gateway's rate limit service.
- Adapted from the workshop's [MCP tool rate limiting lab](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/blob/main/labs/mcp/mcp-tool-rate-limiting.md).

**Needs:** [S0](S0-preflight.md). Uses its own route localhost:8081/rl/mcp (same three systems and team rules as /mcp) so no other module is ever rate limited. Limits on `opsapi_get_site_hours`: 3 per user and 5 per role group (`are-writers`, `are-admins`) per minute.

## Steps

**1. Open the rate-limited route**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
render gateway/47-tool-rate-limits.yaml | kubectl --context $KCTX apply -f -
kubectl --context $KCTX -n agentgateway-system wait rlc/g7-tool-per-user rlc/g7-tool-per-group --for=jsonpath='{.status.state}'=ACCEPTED --timeout=60s
export MCP_URL=$GW_URL/rl/mcp
./scripts/mcp.py eng-dev list
```
- **See:** `unchanged` (the lab applies this file at setup; `created` after a Cleanup), then eng-dev's usual tools. Same endpoint shape as /mcp, on its own path.

**2. Spend eng-dev's limit on one tool**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
for i in 1 2 3 4; do ./scripts/mcp.py eng-dev call opsapi_get_site_hours '{"path":{"site_id":"site-112"}}'; done   # 4th call blocked
```
- **See:** three answers, then `rate limit exceeded (retry after 60s; limit 3, remaining 0)`. The per-user layer stopped the 4th call.
- The gateway answers the denied call itself; the tool server never sees it.
- A new minute mid-loop resets the counter: that is the window rolling over.

**3. Other tools still work**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call opsapi_get_on_call_staff '{"path":{"site_id":"site-112"}}'
```
- **See:** `{"site_id":"site-112","on_call":2}`. Same endpoint, same user, different tool: never counted.

**4. The group layer: sales-dev**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py sales-dev call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'
./scripts/mcp.py sales-dev call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'   # 2nd call blocked by the group limit
```
- **See:** one answer, then `limit 5, remaining 0`. sales-dev used only 2 of their own 3, but the writers group has used its 5 (eng-dev's 4 plus this one).
- Every layer is checked on every call; the tighter one wins. Denied calls count too.

**5. A different group is unaffected**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py admin call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'
```
- **See:** `{"site_id":"site-205","hours":"7am-10pm"}`. admin is in `are-admins`, with its own group and user counters.

**6. The denials in the access log**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context $KCTX -n agentgateway-system logs deploy/mcp-gateway --since=3m | grep 'route=agentgateway-system/g7-rl-mcp' | grep 'reason=RateLimit' | sed -E 's/.*(http.status=[0-9]+).*(error="[^"]*").*(user="[^"]*").*/\3 \1 \2/'
```
- **See:** `user="eng-dev" http.status=200 error="mcp: rate limit exceeded"`, then the same for sales-dev. Each denial names the verified user.
- The HTTP status is 200, not 429: the denial is a JSON-RPC tool error (`isError`), so the agent reads the retry time instead of crashing.
- Alerts must key on `reason=RateLimit`, not on HTTP 429.

**7. The limit config**

- **Go to:** your editor: `gateway/47-tool-rate-limits.yaml`.
- **See:** two RateLimitConfigs (per user on `jwt.sub`, per group on the `are-*` group), both on the `/rl/mcp` route only. One config per layer.

## Say

- Limit the tool that costs money or load, not the endpoint every agent depends on.
- Layers: org, group or team, then user or agent. Any JWT claim can be a layer, so an agent's own identity works the same way.
- Every layer is checked on each call and the tighter one wins.
- The identity is verified before counting, unlike a header such as X-User-ID which a client can change.
- Counters live in the gateway's rate limit service, so they hold across gateway replicas.
- The denial comes back as a clean tool error with the retry time; the tool server never sees the call.

## Don't claim

- Limits are keyed on the tool name in the JSON-RPC request body. A body the gateway cannot parse as one JSON object (for example a JSON-RPC batch, which current MCP clients do not send) is not counted against a tool limit.
- An HTTP 429 on MCP: a tool-level denial is HTTP 200 with a JSON-RPC error (the LLM route in L4 does return 429).
- That the denied call's log line names the tool (it names the user and `reason=RateLimit`; the tool name is empty).
- That `./scripts/logs.sh` (Terminal 2) shows the denials: it only prints tools/list and tools/call lines, and a denied call is logged without an MCP method.
- Several layers inside one RateLimitConfig: v2026.11.1 merges them into one descriptor that never matches. Use one config per layer.

## Cleanup

Counters reset each minute. To remove the route and its limits:

```bash
kubectl --context $KCTX -n agentgateway-system delete enterpriseagentgatewaypolicy g7-tool-rate-limits g7-rl-authz g7-rl-guardrails g7-rl-obo --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete rlc g7-tool-per-user g7-tool-per-group --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete httproute g7-rl-mcp --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete enterpriseagentgatewaybackend g7-rl-mcp --ignore-not-found
```

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G6](G6-mcp-guardrail-service.md) · Next: [A1](A1-a2a-who-calls-whom.md)
<!-- nav:end -->
