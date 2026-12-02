# L7 · Tell callers apart behind a key: API keys and virtual keys

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [L5](L5-llm-cost-and-budgets.md) · Next: [X1](X1-extension-points.md)
<!-- nav:end -->

**Area:** LLM · **Time:** 4 min

## Framing

- Apps, scripts and batch jobs often cannot do an OIDC login, yet they still need an identity, limits and a cost line.
- Handing them the provider key means every app looks the same and nobody can revoke one without breaking all.
- Next: one gateway-issued key per app, limits on the key's metadata, and revocation by deleting a Secret.

**Proves:** The gateway accepts per-app API keys ("virtual keys") stored as Kubernetes Secrets, names the caller from the key's metadata, cuts off one app at its budget while the other keeps working, and revokes a key with no gateway change. The provider key never leaves the gateway.

- Keys are discovered by label (`apiKeyAuthentication.secretSelector`), so each team can own its own key Secret.
- Adapted from the workshop's [virtual keys lab](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/blob/main/labs/security/virtual-keys.md).

**Needs:** [S0](S0-preflight.md). Uses its own route localhost:8081/keys (model "keys-local", the self-hosted model) so no other module changes. Two demo keys: `vk-reporting-demo-0001` (reporting-app, group analytics) and `vk-support-demo-0002` (support-bot, group support). Config: `gateway/49-api-keys.yaml`.

## Steps

**1. No key, a bad key, a good key**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
key_call() { curl -s -o /dev/null -D - -m 90 ${1:+-H "Authorization: Bearer $1"} -H 'content-type: application/json' -d '{"model":"keys-local","max_tokens":20,"messages":[{"role":"user","content":"What does an API gateway do?"}]}' "$GW_URL/keys/v1/chat/completions" | tr -d '\r' | grep -iE '^HTTP|^x-l7-app' | paste -sd' ' - | sed "s/^/${1:-no-key}: /"; }
key_call ""                         # refused: 401, no key
key_call vk-not-a-real-key          # refused: 401, unknown key
key_call vk-reporting-demo-0001
```
- **See:** `401 Unauthorized` twice, then `200 OK` with `x-l7-app: reporting-app`. The app name comes from the key's metadata in the Secret, not from anything the client sent.

**2. The record names the caller, not the provider key**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context "$KCTX" -n agentgateway-system logs deploy/mcp-gateway --since=10m | grep 'route=agentgateway-system/l7-keys' | tail -3 | awk '{o=""; for(i=1;i<=NF;i++) if($i ~ /^(http.status|error|reason|agentgateway.group|agw.ai.original_model|gen_ai.usage.input_tokens|gen_ai.usage.output_tokens)=/) o=o" "$i; print o}'
kubectl --context "$KCTX" -n agentgateway-system logs deploy/mcp-gateway --since=10m | grep 'route=agentgateway-system/l7-keys' | awk '/Bearer|vk-/{n++} END{print "lines carrying a key:", n+0}'
```
- **See:** the 401s with `reason=APIKeyAuth`, then the 200 with `agentgateway.group="analytics"` and its tokens; `lines carrying a key: 0`. The caller's group is on every record, and neither the virtual key nor the provider key is ever logged.

**3. Spend support-bot's allowance**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
for i in 1 2 3; do key_call vk-support-demo-0002; done   # last call refused: 429, blocked by budget
key_call vk-reporting-demo-0001
```
- **See:** support-bot `200 OK` twice, then `429 Too Many Requests`; reporting-app still `200 OK`. The budget keys on the group in the key's metadata (support: 120 tokens a day), so one app is cut off and the other is untouched.

**4. Revoke a key**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context "$KCTX" -n agentgateway-system delete secret l7-key-reporting-app
key_call vk-reporting-demo-0001     # refused: 401, key revoked
```
- **See:** `401 Unauthorized` within seconds. No policy edit, no restart: the gateway watches labelled Secrets, so revoking is deleting one and issuing is adding one.

**5. The keys and the budget**

- **Go to:** your editor: `gateway/49-api-keys.yaml`.
- **Point:** each `l7-key-*` Secret holds a key and its metadata (`app`, `group`), labelled `l7-demo: virtual-keys`.
- **Point:** `l7-keys-auth`: `apiKeyAuthentication` (Strict, by label), the budget discovery, and the `x-l7-app` response header from `apiKey.app`.
- **See:** `l7-key-budgets`: a token budget on `group: support`. The default group dimension reads the JWT group first and the key's group second, so people and apps share one budget model.

## Say

- One key per app or script, issued by the platform; the provider key stays in the gateway.
- The key carries metadata the client cannot forge: app, team, tier. Limits, budgets and logs key on it.
- Revoke one app without touching the others: delete its Secret. Rotate by adding the new key first.
- Keys live as Kubernetes Secrets, so GitOps, RBAC and an external secret store all work as they do today.
- The same budgets and rate card from L5 apply: tokens or dollars, per group, Block or Audit.

## Don't claim

- That the app name is in this lab's access log: the shared log format adds JWT fields only. The group is there; adding `apiKey.app` is one line in the gateway-wide log policy, left alone here.
- A self-service key portal or key expiry: keys are Secrets you create and delete (or sync from a vault).
- That keys are hashed at rest: they sit in the Secret as written; protect them like any Secret.
- Per-key budgets by key name: budgets key on metadata (the group here); give each app its own group for one budget per app.

## Cleanup

```bash
kubectl --context "$KCTX" -n agentgateway-system exec deploy/ext-cache-enterprise-agentgateway -- sh -c 'n=0; for k in $(redis-cli --scan --pattern "*l7-key-budgets*"); do redis-cli del "$k" >/dev/null; n=$((n+1)); done; echo "cleared $n L7 budget counters"'
render gateway/49-api-keys.yaml | kubectl --context "$KCTX" apply -f - | grep -E 'created|configured' || echo "L7 objects unchanged"
```

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [L5](L5-llm-cost-and-budgets.md) · Next: [X1](X1-extension-points.md)
<!-- nav:end -->
