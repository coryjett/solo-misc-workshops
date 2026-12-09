# 12 · Cost attribution and budgets

Every model request is priced, attributed to a team and a user, and refused once a budget is spent.

**Time:** 60 min · **Proves:** Spend by team and user; budgets enforced

## Goal

- Each LLM request carries a USD cost from the gateway's rate card.
- Spend is attributed by the built-in dimensions (user, group, model, provider, virtualKey) and a custom `team` dimension from Entra groups.
- `EnterpriseAgentgatewayBudget` caps spend per user and per team, in USD or tokens; Block refuses, Audit only reports.
- The Cost Management dashboard shows spend by team and user, with CSV export.
- Usage leaves the gateway as records you can charge back from.
- Success: spend shows per team and per user, and a request over budget gets **429**.

## Before you start

- Parts 04 and 08 done: Entra tokens validated at the Gateway; models `standard` and `premium` published by part 08.
- The agentgateway UI installed, with proxy traces reaching its collector: either part 11 step 6, or step 2 here.
- Two test users: `DEV_TOKEN` (developer group) and `USER_TOKEN` (user group), from part 04 step 3.
- After part 03: step 1 changes the `enterprise-agentgateway` Helm release. Put those values in its values file in Git instead (see the README).
- `source env.sh`. This part uses `GATEWAY_NS`, `GATEWAY_NAME`, `GW_URL`, `AGW_ENT_NS` and `STANDARD_MODEL_ID` (part 08) from it.
- New in this part (shell only, derived from `USER_TOKEN`):

```bash
jwt() { jq -rR 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d' <<<"$1"; }   # from part 04
export TEST_USER_SUB=$(jwt "$USER_TOKEN" | jq -r .sub)   # the "user" dimension for Entra users is the sub claim
echo "$TEST_USER_SUB"
llm() {  # token model prompt: prints the HTTP status
  curl -s -o /dev/null -w '%{http_code}\n' "$GW_URL/v1/chat/completions" \
    -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
    -d "{\"model\":\"$2\",\"messages\":[{\"role\":\"user\",\"content\":\"$3\"}]}"
}
```

## Steps

**1. Turn on the cost dashboard and the team dimension**

- **Run:**

```bash
helm upgrade enterprise-agentgateway \
  oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts/enterprise-agentgateway \
  --kube-context "$KCTX" -n "$AGW_ENT_NS" --version "$AGW_ENT_VERSION" --reuse-values \
  -f <(envsubst < manifests/12-agw-cost-values.yaml)
kubectl --context "$KCTX" -n "$AGW_ENT_NS" get configmap agentgateway-enterprise-budget-dimensions -o yaml | grep -A2 'id: team'
```

- **See:** The `team` entry in the dimensions ConfigMap. The controller syncs it to the gateway namespaces and pushes it to running proxies; nothing restarts.
- `ui.features.costManagement` is off by default because the dashboard reads ClickHouse heavily; size ClickHouse before production.

**2. Traces to the UI collector** (skip if part 11 step 6 is in place)

- **Run:**

```bash
envsubst < manifests/12-ui-tracing.yaml | kubectl --context "$KCTX" apply -f -
```

- **See:** Policy `tracing` accepted. Cost Management is built from these spans.

**3. Price one request**

- **Run:**

```bash
llm "$DEV_TOKEN" standard "What does an API gateway do?"
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs deploy/"$GATEWAY_NAME" --since=2m \
  | grep 'agw.ai.usage.cost.total' | tail -1 | tr ' ' '\n' \
  | grep -E '^(http.status|user|team|gen_ai.request.model|gen_ai.usage.input_tokens|gen_ai.usage.output_tokens|agw.ai.usage.cost.total)='
```

- **See:** `200`, then one line per field: status, user, team (if part 11 step 6 is applied), model, tokens, and `agw.ai.usage.cost.total` in USD.
- The built-in catalog prices common provider models. A model it cannot price adds no USD spend (tokens still count).

**4. Your rate card** (optional: contract prices or self-hosted models)

- **Run:**

```bash
PARAMS=$(kubectl --context "$KCTX" -n "$GATEWAY_NS" get gateway "$GATEWAY_NAME" -o jsonpath='{.spec.infrastructure.parametersRef.name}')
echo "parametersRef: ${PARAMS:-none}"
envsubst < manifests/12-rate-card.yaml | yq 'select(.kind == "ConfigMap")' | kubectl --context "$KCTX" apply -f -
if [ -z "$PARAMS" ]; then
  envsubst < manifests/12-rate-card.yaml | kubectl --context "$KCTX" apply -f -
  kubectl --context "$KCTX" -n "$GATEWAY_NS" patch gateway "$GATEWAY_NAME" --type merge -p \
    '{"spec":{"infrastructure":{"parametersRef":{"group":"enterpriseagentgateway.solo.io","kind":"EnterpriseAgentgatewayParameters","name":"poc-proxy-params"}}}}'
else
  kubectl --context "$KCTX" -n "$GATEWAY_NS" patch enterpriseagentgatewayparameters "$PARAMS" --type merge -p \
    '{"spec":{"modelCatalog":{"sources":[{"configMap":{"name":"poc-model-costs","key":"catalog.json"}}]}}}'
fi
kubectl --context "$KCTX" -n "$GATEWAY_NS" rollout status deploy/"$GATEWAY_NAME"
llm "$DEV_TOKEN" standard "What does an API gateway do?"
```

- **See:** The proxy re-rolls; the next request's `agw.ai.usage.cost.total` uses your rates.
- If `PARAMS` names an `AgentgatewayParameters` (open source kind) rather than an Enterprise one, add `spec.modelCatalog` to that object instead.
- The **Model Cost Catalog** tab in the UI shows the effective prices.

**5. Budgets**

- **Run:**

```bash
envsubst < manifests/12-budgets.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaybudget poc-budgets
```

- **See:** `ACCEPTED True  ENFORCED True`.
- Four entries: $25 a day per user (Block), $500 a month for team `dev` (Block), $200 a month for team `users` (Audit), 300 tokens a day for the user-group test user (Block).

**6. Spend one user's budget**

- **Run:**

```bash
for i in 1 2 3 4 5 6; do llm "$USER_TOKEN" standard "Explain an API gateway in three sentences."; done
llm "$DEV_TOKEN" standard "Explain an API gateway in three sentences."
```

- **See:**
  - The user-group test user: `200` until about 300 tokens are used, then `429`.
  - The developer: `200`. Only the test user's exact entry is spent.
- The call that crosses the line still completes; the next one is refused.
- Audit entries never refuse; the proxy logs `outcome="over_limit_audit"` instead.

**7. Read the live counters**

- **Run:**

```bash
EXT_CACHE=$(kubectl --context "$KCTX" -n "$AGW_ENT_NS" get deploy -o name | grep ext-cache | head -1)
echo "$EXT_CACHE"      # e.g. deployment.apps/ext-cache-enterprise-agentgateway
kubectl --context "$KCTX" -n "$AGW_ENT_NS" exec "$EXT_CACHE" -- sh -c \
  'redis-cli --scan --pattern "*poc-budgets*" | while IFS= read -r k; do echo "$(redis-cli get "$k")  $k"; done'
```

- **See:** One counter per budget entry and subject value: tokens, or USD in millionths of a dollar. Shared by every proxy replica.
- _Unverified:_ the ext-cache (Redis) location and key format. They are not a documented interface. Use the dashboard for anything official.

**8. Spend by team and user in the dashboard**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$AGW_ENT_NS" port-forward svc/enterprise-agentgateway-ui 4000:80
```

- Open http://localhost:4000, then **Cost Management**.
- **See:**
  - **Dashboard**: set **Spend by** to `Team`, then `User`. Both test users and both teams appear.
  - **Budgets**: `poc-budgets` entries with live usage; the test user's token entry is over its limit.
  - **Dimensions**: the `team` attribute from step 1.
- Use **Export CSV** on the dashboard for a scoped spend extract.

**9. Usage records for chargeback**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs deploy/"$GATEWAY_NAME" --since=30m \
  | grep 'agw.ai.usage.cost.total' | wc -l
```

- **See:** One access log record per priced request. Three ways out:
  - Stdout, picked up by your existing node log shipper.
  - OTLP to your collector (part 11 step 6), then to Splunk, S3 or a warehouse. Part 11 adds `user` and `team` to each record.
  - CSV export from the dashboard.
- For Prometheus: `sum by (gen_ai_request_model) (increase(agentgateway_gen_ai_client_token_usage_sum[1d]))` for tokens. A cost counter (`gen_ai_client_cost`, unit usd) is also exported; check its exact name on the proxy `:15020/metrics`.

## Check

- The dashboard shows spend for teams `dev` and `users` and for both test users.
- The user-group test user gets `429` after its 300-token allowance; the developer still gets `200`.
- `kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaybudget poc-budgets` shows `ENFORCED True`.

## Roll back

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" delete enterpriseagentgatewaybudget poc-budgets --ignore-not-found
kubectl --context "$KCTX" -n "$GATEWAY_NS" delete enterpriseagentgatewaypolicy poc-budget-enforcement --ignore-not-found
kubectl --context "$KCTX" -n "$AGW_ENT_NS" exec "$EXT_CACHE" -- sh -c \
  'for k in $(redis-cli --scan --pattern "*poc-budgets*"); do redis-cli del "$k" >/dev/null; done'
```

- Rate card: remove `spec.modelCatalog` from the parameters (or the `parametersRef` if this part added it), then delete ConfigMap `poc-model-costs`.
- Dashboard and dimension: remove `ui.features.costManagement` and `budgetDimensions` from your Helm values file, then upgrade the release with that file.
- Delete `12-ui-tracing.yaml` only if part 11 replaces it.

## Notes

- Spend is tokens times the rate card. It is an estimate and may not match the provider invoice line for line.
- The default `group` dimension reads a singular `group` claim (or `apiKey.group`). Entra sends `groups` as a list of GUIDs, so this part adds `team` instead.
- `user` for Entra users is `sub`, which is pairwise per app registration. Stable for one API, but not the same value as `oid`.
- Your `attributes` list replaces the default list. Keep the `virtualKey` entry or virtual-key budgets stop matching.
- An empty or failing dimension expression leaves the dimension unset; budgets keyed on it do not match that request.
- USD limits are whole dollars, so the smallest USD cap is $1. Use a token entry to trip a budget quickly.
- Windows: `Day`, `Week`, `Month` (30 days, not calendar), `Year`. Counters live in the ext-cache Redis.
- Teams can own budgets in their own namespaces: set `discovery.namespaces.from: Selector` on the policy and label those namespaces.
- Budget entries can notify at a threshold (webhook or Slack). See "Send budget notifications".
- Callers without Entra (scripts, batch jobs) use virtual keys; their metadata (`group`, `user`) feeds the same dimensions.
- Shown here on the Gateway; target an HTTPRoute instead to limit enforcement to one route.
- _Unverified:_ dashboard pivots on the custom `team` dimension for JWT traffic (the doc examples attribute via virtual key metadata).

## References

- [Budget and spend limits](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/cost-controls/budget-limits/)
- [Set up budgets](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/cost-controls/budget-limits/setup/)
- [Customize budgets: add a custom budget dimension](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/cost-controls/budget-limits/customize/#custom-dimensions)
- [Send budget notifications](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/cost-controls/budget-limits/notifications/)
- [Model costs](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/cost-controls/costs/)
- [LLM cost tracking](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/cost-controls/cost-tracking/)
- [Cost dashboard](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/cost-controls/dashboard/)
- [Virtual keys](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/cost-controls/virtual-keys/)
- [Set up the UI](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/ui/setup/)
