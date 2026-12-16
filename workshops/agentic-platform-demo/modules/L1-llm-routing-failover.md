# L1 · LLM routing and failover (virtual models)

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [K10](K10-kagent-evaluations.md) · Next: [L2](L2-llm-access-by-identity.md)
<!-- nav:end -->

**Area:** LLM · **Time:** 5 min

## Framing

- Applications break when their primary AI model becomes unavailable or slow.
- Manually switching between cloud and local models requires complex client logic.
- Next: one model name that prefers the self-hosted model and can fail over to a hosted one.

**Proves:** Clients call one model name; the gateway picks the real backend and fails over when one is unhealthy.

**Needs:** [S0](S0-preflight.md).

## Steps

**1. Ask the auto model**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/chat.py eng-dev auto 'In one sentence, what is an API gateway?'
```
- **See:** "auto" answers from the self-hosted model, in about 5 seconds. The first line names the model that answered.

**2. Then in the UI**

- **Go to:** Solo UI (http://localhost:8082).
- **Point:** **Dashboard**: token usage by model.
- **Point:** **Tracing** (5m).
- **See:** the `POST /v1/chat/completions` row and the model that answered.

**3. The routing config**

- **Go to:** your editor: `gateway/40-models.yaml`.
- **See:** `auto` = self-hosted first, cloud second.
- Health eviction on 5xx and 429.

## Say

- Flip the priorities for edge sites: cloud first, local fallback.
- Conditional and callout routing let an external signal pick the model (see X1).

## Don't claim

- Failover is shown as config, not forced live. Keep prompts short: the self-hosted model is a small lab box.

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [K10](K10-kagent-evaluations.md) · Next: [L2](L2-llm-access-by-identity.md)
<!-- nav:end -->
