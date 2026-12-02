# L4 · Token budgets per user

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [L3](L3-llm-prompt-guard.md) · Next: [L5](L5-llm-cost-and-budgets.md)
<!-- nav:end -->

**Area:** LLM · **Time:** 4 min

## Framing

- Individual users or teams can exhaust company budgets with unlimited requests.
- Tracking usage accurately is hard when clients manipulate identity headers easily.
- Next: a budget per user, and what happens when it runs out.

**Proves:** A token budget per user, keyed on the verified identity, so changing a header can't reset it.

- Each user has their own counter.
- Adapted from the workshop's [global rate limiting lab](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/blob/main/labs/rate-limiting/global-rate-limiting.md).

**Needs:** [S0](S0-preflight.md). Uses its own route localhost:8081/budget (model "budget", the self-hosted model) so no other module is ever rate limited.

## Steps

**1. Spend eng-dev's budget**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
for i in 1 2 3 4; do llm_call eng-dev budget budget "What does an API gateway do?"; done
```
- **See:** `x-ratelimit-remaining` drains with each call, then `429 Too Many Requests`.
- `llm_call` is a plain chat completion to `/budget/v1/chat/completions` (see `env.sh`).
- A new minute mid-loop sends remaining back to 100: that is the window resetting.
- The limiter counts its own estimate of input tokens, not the model's reported usage.

**2. Same question as sales-dev**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
llm_call sales-dev budget budget "What does an API gateway do?"
```
- **See:** `200 OK` with a full budget. Every user has their own counter.

**3. Same thing in the UI**

- **Go to:** Solo UI (http://localhost:8082).
- **Point:** **Dashboard**: token usage by model.
- **Point:** **Policies**: `llm-budget-per-user`.
- **Point:** **Tracing** (5m).
- **See:** `POST /budget/...` rows, 200s then 429s. Steps 1 and 2, as the gateway saw them.

**4. The budget config**

- **Go to:** your editor: `gateway/43-token-budget.yaml`.
- **See:** 100 input tokens per minute, keyed on `jwt.sub`.
- Attached to the `/budget` route only; same prompt guards as L3.

## Say

- Budgets by user, team (any JWT claim, e.g. jwt.groups) or tier.
- Request-based or token-based.
- Counters live in the gateway's rate limit service so they hold across gateway replicas.
- The claim is verified before counting, unlike a header such as X-User-ID which a client can change.
- Same policy shape works per model or per route.

## Don't claim

- Dollar budgets from this module (cost tracking is separate).
- Output-token limits (this counts input tokens).
- That the count equals the provider's billed tokens (it is the gateway's estimate).

## Cleanup

None: the config is part of the lab and the module only sends requests. Budget counters reset each minute.

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [L3](L3-llm-prompt-guard.md) · Next: [L5](L5-llm-cost-and-budgets.md)
<!-- nav:end -->
