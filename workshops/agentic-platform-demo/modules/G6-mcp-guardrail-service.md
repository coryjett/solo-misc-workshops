# G6 · Your guardrail service: a third-party check on every tool call

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G5](G5-mcp-tool-search.md) · Next: [G7](G7-mcp-tool-rate-limits.md)
<!-- nav:end -->

**Area:** MCP · **Time:** 6 min

## Framing

- Many security teams already run a DLP service, an LLM judge or an in-house rules engine, and want it in the path of every AI tool call.
- Built-in masking is not enough for them: the check must read the caller and the tool arguments, and it must be their service.
- Next: the gateway asks an outside guard before and after each tool call, and the guard's rules change with no gateway change.

**Proves:** The gateway sends every tool call to your own guardrail service: it refuses arguments that break a rule, redacts results, and its failure mode is a gateway setting.

- The guard gets the verified caller from the gateway, not from the client.
- Adapted from the workshop's [MCP guardrails lab](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/blob/main/labs/mcp/mcp-guardrails.md).

**Needs:** [S0](S0-preflight.md). Same three systems as [G1](G1-mcp-per-team-tools.md) at a separate path, localhost:8081/guard/mcp; /mcp is untouched.

## Steps

**1. Start the guard and point at its route**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./tools/g6-guard/setup.sh
export MCP_URL=$GW_URL/guard/mcp
```
- **See:** `g6-guard ready: Running`. The guard is a small Python service; the gateway calls it on every `tools/call` at this path.

**2. An allowed call passes**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py sales-dev call inventory_check_stock '{"site_id":"site-112","sku":"SKU-4471"}'
```
- **See:** `site-112 SKU-4471: 38 units`. site-112 is in the east region, which sales-dev may query.

**3. A call outside the caller's region is refused**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
# refused by the guard: site-205 is in the west region
./scripts/mcp.py sales-dev call inventory_check_stock '{"site_id":"site-205","sku":"SKU-4471"}'
```
- **See:** `guard: site-205 is in region west; sales-dev may only query east. Request access: https://approvals...`. The guard read the `site_id` argument and the caller, and the agent gets the reason and an approval link.

**4. The guard redacts a result**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1001"}'
```
- **See:** `Phone: [PHONE REDACTED BY GUARD]` and `DOB: [DOB REDACTED]`. The guard masks the phone; the gateway's built-in masking (the same as G3 on /mcp) runs after it, so nothing the guard misses gets through. eng-dev is used here because records tools are engineering's; this route keeps the same team rules as /mcp.

**5. The guard's decision log**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context kind-agentic-demo -n agentgateway-system logs deploy/g6-guard --tail=5
```
- **See:** one JSON line per decision: `allow`, `deny` with the reason, `redact` with hit counts. This is the record a security team keeps in its own tooling.

**6. Stop the guard**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context kind-agentic-demo -n agentgateway-system scale deploy/g6-guard --replicas=0
kubectl --context kind-agentic-demo -n agentgateway-system wait --for=delete pod -l app=g6-guard --timeout=60s
# refused: guard down, FailClosed
./scripts/mcp.py sales-dev call inventory_check_stock '{"site_id":"site-112","sku":"SKU-4471"}'
MCP_URL=$GW_URL/mcp ./scripts/mcp.py sales-dev call inventory_check_stock '{"site_id":"site-112","sku":"SKU-4471"}'
kubectl --context kind-agentic-demo -n agentgateway-system scale deploy/g6-guard --replicas=1
kubectl --context kind-agentic-demo -n agentgateway-system rollout status deploy/g6-guard --timeout=90s
```
- **See:** `guardrail check failed` on /guard/mcp, while /mcp still answers `38 units`. This route is set to `FailClosed`: no guard, no tool calls; `FailOpen` would pass calls unchecked.

**7. Change a rule, no gateway change**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context kind-agentic-demo -n agentgateway-system get enterpriseagentgatewaypolicy g6-guard-callout -o jsonpath='{.metadata.generation}{"\n"}'
kubectl --context kind-agentic-demo -n agentgateway-system patch configmap g6-guard-rules --type merge -p '{"data":{"rules.json":"{\"regions\":{\"east\":[\"site-112\"],\"west\":[\"site-205\"]},\"users\":{\"admin\":[\"east\",\"west\"],\"eng-dev\":[\"east\"],\"sales-dev\":[\"east\",\"west\"]},\"blocked_tools\":[\"delete_customer_record\"],\"redact\":[{\"name\":\"PHONE\",\"regex\":\"\\\\b\\\\d{3}-\\\\d{3}-\\\\d{4}\\\\b\"}],\"approval_url\":\"https://approvals.example.internal/request\"}"}}'
sleep 4
./scripts/mcp.py sales-dev call inventory_check_stock '{"site_id":"site-205","sku":"SKU-4471"}'
kubectl --context kind-agentic-demo -n agentgateway-system get enterpriseagentgatewaypolicy g6-guard-callout -o jsonpath='{.metadata.generation}{"\n"}'
```
- **See:** `site-205 SKU-4471: 0 units`, and the gateway policy generation is the same before and after. The rule lives in the guard's own config, so the security team changes it without a gateway deploy.

**8. The policy file**

- **Go to:** your editor: `gateway/46-guardrail-webhook.yaml`.
- **Point:** `g6-guard-callout`: `tools/call: Full`, `failureMode: FailClosed`, `metadata: { user: jwt.preferred_username }`.
- **See:** the three settings behind steps 2 to 7. Before and after each call, what happens when the guard is down, and the verified caller sent to the guard.

## Say

- Any service that speaks the gateway's guardrail protocol can sit here: a vendor DLP, an LLM judge, or your own rules.
- The guard sees the tool arguments and the result, so it can act on a site, an amount or a recipient, not just a tool name.
- Each guard picks its failure mode: FailClosed where a missed check is unacceptable, FailOpen where uptime matters more.

## Don't claim

- That the approval link approves anything: the gateway refuses and ends the call; approval happens outside and the agent retries.
- That the guard is a product component: it is a 100-line demo service; the callout protocol and `failureMode` are the product.
- That FailOpen was shown live: this route is FailClosed; FailOpen is the same field with the other value.

## Cleanup

```bash
./tools/g6-guard/setup.sh
unset MCP_URL
```

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G5](G5-mcp-tool-search.md) · Next: [G7](G7-mcp-tool-rate-limits.md)
<!-- nav:end -->
