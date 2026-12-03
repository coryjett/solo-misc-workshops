# X3 · Cedar as the policy engine: readable rules, forbid wins

<!-- nav:start -->
[All modules](README.md) · [Platform](README.md#platform) · Previous: [X2](X2-ext-authz-policy-engine.md) · Next: [R0](R0-registry-open-source-workflow.md)
<!-- nav:end -->

**Area:** Platform · **Time:** 5 min

## Framing

- Access rules written in code or scattered across gateways are hard for a security reviewer to read and sign off.
- Cedar policies read like sentences: who may do what to which resource, and a forbid always beats a permit.
- Next: the gateway asks a Cedar decision service on every MCP tool call, with the caller's identity and the tool arguments, and enforces the answer.

**Proves:** A Cedar policy is the decision point for an MCP route over ext_authz. Readable permit and forbid rules decide each tool call by group and by argument, a forbid overrides every permit (an admin included), a policy change takes effect with no gateway change, and the route fails closed when the engine is down.

- The decision service is about 250 lines of Go on the open source cedar-go library, built with the lab. The gateway forwards the headers and the JSON-RPC body; the service turns them into a Cedar request: principal (user and groups from the verified token), action, resource (the tool), context (the tool arguments).
- Adapted from the lab's [Cedar ext_authz workshop](../../cedar-extauthz/README.md). Same hook as [X2](X2-ext-authz-policy-engine.md), a different engine.

**Needs:** [S0](S0-preflight.md) and `jq`. Uses its own route localhost:8081/cedar/mcp (same three systems, team rules, guardrails and On-Behalf-Of as /mcp), so no other module depends on Cedar. The policy is `tools/x3-cedar/policy.cedar`, loaded as ConfigMap `x3-cedar-policy`. The image is built by `up.sh`; on an older lab, `setup.sh` builds it (Docker).

## Steps

**1. Start Cedar and open its route**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./tools/x3-cedar/setup.sh
export MCP_URL=$GW_URL/cedar/mcp
./scripts/mcp.py eng-dev list
```
- **See:** `x3-cedar ready: 1 replica(s), route http://localhost:8081/cedar/mcp`, then eng-dev's usual 6 tools. The handshake and tools/list pass: the policy only judges tool calls.

**2. Read the policy**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
grep -v '^//' tools/x3-cedar/policy.cedar
```
- **See:** two `permit` rules (engineering, admins) and one `forbid` rule (customer `C-1002`). A reviewer can read who may do what without knowing the gateway; anything not permitted is denied.

**3. A permit allows the call**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1001"}'
```
- **See:** `Customer C-1001: Jordan Rivera` with DOB and phone redacted. Cedar said yes (`engineering-may-call-tools`), then the gateway's own team rules and guardrails still ran.

**4. Forbid overrides permit, even for an admin**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py admin call records_lookup_customer '{"customer_id":"C-1001"}'
./scripts/mcp.py admin call records_lookup_customer '{"customer_id":"C-1002"}'   # denied by Cedar (403)
```
- **See:** the admin gets C-1001, then `HTTP 403: denied by Cedar: forbid restricted-customer matched (forbid overrides permit)`. The admin permit still matches; in Cedar a matching forbid always wins, so a hard rule cannot be undone by a broader permit.

**5. No permit means no call**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
MCP_URL=$GW_URL/mcp ./scripts/mcp.py sales-dev call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'
./scripts/mcp.py sales-dev call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'   # denied by Cedar (403)
```
- **See:** `{"site_id":"site-205","hours":"7am-10pm"}` on /mcp, then `HTTP 403: denied by Cedar: no permit policy matches sales-dev calling opsapi_get_site_hours (default deny)` on /cedar/mcp. The gateway's team rule allows it; Cedar has no permit for sales, and both must say yes.

**6. The decisions in Cedar's log**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context $KCTX -n agentgateway-system logs deploy/x3-cedar --since=10m | grep -E '^(ALLOW|DENY)'
```
- **See:** one line per tool call with the user, tool, arguments and the policy that decided: `permit=engineering-may-call-tools`, `forbid restricted-customer`, `default deny`. The audit trail names the rule, and the token never reaches the log.

**7. Change the policy, not the gateway**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
grep -A2 'sales-may-call-opsapi' modules/files/x3-policy-sales-opsapi.cedar
kubectl --context $KCTX -n agentgateway-system create configmap x3-cedar-policy --from-file=policy.cedar=modules/files/x3-policy-sales-opsapi.cedar --dry-run=client -o yaml | kubectl --context $KCTX apply -f -
kubectl --context $KCTX -n agentgateway-system rollout restart deploy/x3-cedar
kubectl --context $KCTX -n agentgateway-system rollout status deploy/x3-cedar --timeout=90s
./scripts/mcp.py sales-dev call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'
```
- **See:** the new rule (`permit` team-sales `when { resource.server == "opsapi" }`), then `{"site_id":"site-205","hours":"7am-10pm"}`. One permit added and the service reloaded; no gateway object changed.
- The forbid still applies to sales too: a new permit can widen access but never past a forbid.

**8. Cedar down: the route fails closed**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context $KCTX -n agentgateway-system scale deploy/x3-cedar --replicas=0
kubectl --context $KCTX -n agentgateway-system wait pod -l app=x3-cedar --for=delete --timeout=60s
./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1001"}'   # denied: no decision, fail closed (403)
MCP_URL=$GW_URL/mcp ./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1001"}'
kubectl --context $KCTX -n agentgateway-system scale deploy/x3-cedar --replicas=1
```
- **See:** `HTTP 403` on /cedar/mcp, while /mcp still answers. No decision means no call, and only the route that uses the engine is affected.

**9. The hook itself**

- **Go to:** your editor: `gateway/53-cedar.yaml`.
- **Point:** policy `x3-cedar-extauth`: `extAuth` with a `backendRef` to the x3-cedar Service, `grpc: {}`, `forwardBody` and `failureMode: FailClosed`, on the `/cedar/mcp` route only.
- **See:** the same six lines of gateway config as X2 with OPA; only the backend changed. The rules live in the `.cedar` file.

## Say

- Cedar policies read like sentences: a security reviewer can sign off on the file itself.
- Deny by default, and a forbid always beats a permit: hard rules stay hard however access grows.
- The engine sees who is calling (the verified token) and what they ask for (tool name and arguments).
- The gateway's own team rules, guardrails and On-Behalf-Of still run: the engine adds a check, it does not replace them.
- Policy owners change the `.cedar` file; platform owners never touch the gateway for it.
- No decision means no call: the route fails closed, and it can be set to fail open per route.

## Don't claim

- That an MCP client gets a clean tool error: an ext_authz denial is HTTP 403 before the MCP session, unlike the in-band JSON-RPC error of G7.
- That the policy reloads live: the service reads it at start, so a change here is a ConfigMap update plus a restart. Watching the file or pulling from a policy store is a few lines more, not shown.
- That a Cedar schema validates the policy here: no schema is loaded; a policy that does not parse stops the service, and the route then fails closed.
- That the service checks the token signature: the gateway verified it (JWT policy) before ext_authz; the service only reads the claims.
- A hosted Cedar product (for example a cloud policy store): this is the open source cedar-go library in a small service.
- That Cedar sees the gateway's MCP fields (target, tool after prefix stripping): it sees the raw HTTP request, so the rules match the prefixed tool name and derive `server` from the prefix.
- That the LLM route uses it: the source workshop also has an LLM model allowlist, not built in this lab.

## Cleanup

```bash
unset MCP_URL
./tools/x3-cedar/setup.sh
```

<!-- nav:start -->
[All modules](README.md) · [Platform](README.md#platform) · Previous: [X2](X2-ext-authz-policy-engine.md) · Next: [R0](R0-registry-open-source-workflow.md)
<!-- nav:end -->
