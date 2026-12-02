# L5 · What it costs: rate card, dollar budgets, usage export

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [L4](L4-llm-token-budgets.md) · Next: [X1](X1-extension-points.md)
<!-- nav:end -->

**Area:** LLM · **Time:** 5 min

## Framing

- Token counts do not answer finance: they want dollars by user, team and model.
- A budget nobody enforces is a report; one that blocks needs the verified identity.
- Next: a price on every request, a budget that blocks, and the record you can export.

**Proves:** The gateway prices each request from a rate card, counts spend per user and per model, and blocks a user whose budget is spent while others keep working.

- Budgets are a CRD (`EnterpriseAgentgatewayBudget`): USD or tokens, per user, group, model or provider, Block or Audit.
- Adapted from the workshop's [LLM cost management lab](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/blob/main/labs/observability/llm-cost-management.md).

**Needs:** [S0](S0-preflight.md). Uses its own route localhost:8081/cost (models "cost-local", the self-hosted model, and "cost-cloud", OpenAI gpt-4.1-mini for admins) so no other module is ever blocked. Config: `gateway/45-cost.yaml`.

## Steps

**1. Price one request on each model**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
llm_call admin cost cost-cloud "What does an API gateway do?"
llm_call admin cost cost-local "What does an API gateway do?"
kubectl --context "$KCTX" -n agentgateway-system logs deploy/mcp-gateway --since=10m | grep 'route=agentgateway-system/l5-cost' | tail -2 | awk '{o=""; for(i=1;i<=NF;i++) if($i ~ /^(http.status|user|agw.ai.original_model|gen_ai.usage.input_tokens|gen_ai.usage.output_tokens|agw.ai.usage.cost.total)=/) o=o" "$i; print o}'
```
- **See:** the cost-cloud line ends in `agw.ai.usage.cost.total=0.0000...` (USD); cost-local has tokens but no cost. The built-in rate card knows OpenAI list prices; a self-hosted model is $0.00 until you price it (step 5).
- This is the per-request usage record: user, model, tokens, dollars, status.

**2. Spend eng-dev's allowance**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
for i in 1 2 3 4; do llm_call eng-dev cost cost-local "What does an API gateway do?"; done   # last calls 429, blocked by budget
```
- **See:** `200 OK` twice, then `429 Too Many Requests`. eng-dev has a 120-token daily allowance and each call uses about 80.
- The budget counts the model's reported usage after each response, so the call that crosses the line still completes; the next one is refused.

**3. Same question as sales-dev**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
llm_call sales-dev cost cost-local "What does an API gateway do?"
```
- **See:** `200 OK`. Only eng-dev's exact entry is spent; everyone else is on the $5 a day default.

**4. Read the budget counters**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context "$KCTX" -n agentgateway-system get enterpriseagentgatewaybudget l5-cost-budgets
./modules/files/l5-spend.sh
```
- **See:** `ACCEPTED True  ENFORCED True`, then one row per budget and subject: admin's dollars, gpt-4.1-mini's dollars, eng-dev's tokens. Live counters, shared by every gateway replica.

**5. The budgets and the rate card**

- **Go to:** your editor: `gateway/45-cost.yaml`.
- **Point:** `l5-cost-budgets`: $5 a day per user (Block), 120 tokens a day for eng-dev (Block), $100 a month on gpt-4.1-mini (Audit: reported, never interrupts).
- **Point:** `l5-model-costs`: a contract price for gpt-4.1-mini under list, and a price for the self-hosted model.
- **See:** budgets are plain YAML for GitOps. The rate card overlay is one source line in the gateway's parameters; this shared lab leaves it unwired because that restarts the proxy.

## Say

- Spend by user, team, model and provider, from one rate card the platform team owns.
- The rate card overlays the built-in list prices: contract discounts, self-hosted models, context tiers.
- Budgets in dollars or tokens; Block returns 429, Audit only reports; windows of a day, week, month or year.
- An exact entry beats the wildcard, so one user can get more or less than the default.
- Teams can own budgets in their own namespace; a team cap can only tighten the platform one.
- The usage record exports anywhere: access log to a SIEM or S3 via your log shipper, or OTLP straight to a collector.
- With the cost dashboard turned on, the Solo UI pivots spend by provider, model, group and user, with CSV export.

## Don't claim

- That the cost dashboard is on in this lab (it is a Helm flag, off here).
- Group budgets in this lab: the default group dimension reads a `group` claim, and this realm sends a `groups` list. One Helm value remaps it.
- A live dollar block: USD amounts are whole dollars, so the smallest cap is $1, thousands of requests here. The live block is the token entry.
- That spend reconciles line for line with the provider invoice (it is tokens times the rate card).

## Cleanup

```bash
./modules/files/l5-spend.sh --reset
```

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [L4](L4-llm-token-budgets.md) · Next: [X1](X1-extension-points.md)
<!-- nav:end -->
