# 11 · Observability: Datadog, Prometheus, LangSmith, Splunk

Gateway and agent telemetry lands in the tools you already use, without losing the Solo UIs.

**Type:** Show · **Time:** 60 min · **Proves:** Telemetry lands where you already look

## Goal

- Know, per tool, how each one is supported: documented, documented pattern, or _Unverified_ (test it in the POC).
- Prometheus and Grafana: gateway and kagent metrics scraped by your Prometheus Operator, dashboard in Grafana.
- Datadog: gateway metrics through OpenMetrics, gateway and agent traces over OTLP.
- LangSmith: gateway LLM traces; BYO agents trace themselves.
- Splunk: gateway access logs over OTLP to a collector with the Splunk HEC exporter.
- One collector you own fans telemetry out, so the agentgateway UI (lab 12 cost dashboard) and the kagent UI keep their data.

## Before you start

- Labs 04 and 08 done: Entra tokens at the gateway; `access-log-identity` policy from lab 08 applied.
- The agentgateway UI installed ([Set up the UI](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/ui/setup/)). Lab 12 also needs it.
- Only the parts you use: kube-prometheus-stack, a Datadog org and API key, a LangSmith API key, a Splunk HEC token and URL.
- After lab 03: steps 2 and 7 change the `enterprise-agentgateway` and `kagent` Helm releases. Put those values in their values files in Git instead (see the README).
- `source env.sh`. This lab uses `GATEWAY_NS`, `GATEWAY_NAME`, `GW_URL`, `AGW_ENT_NS` and `KAGENT_RELEASE` from it, and `DEV_TOKEN` from lab 04 in your shell.
- New variables in this lab:

```bash
export OTEL_NS="observability"                     # where your collector runs
export PROM_NS="monitoring"                        # kube-prometheus-stack namespace
export PROM_RELEASE="kube-prometheus-stack"        # its Helm release name (the "release" label)
export PROM_SA="kube-prometheus-stack-prometheus"  # ServiceAccount that Prometheus runs as
export DD_SITE="datadoghq.com"                     # your Datadog site
export DD_ENV="poc"                                # env tag on metrics
export SPLUNK_HEC_URL="https://splunk.example.internal:8088/services/collector"
export SPLUNK_INDEX="agentgateway"
# Secrets: export in your shell only, never in a file you commit
export DD_API_KEY=""  LANGSMITH_API_KEY=""  SPLUNK_HEC_TOKEN=""
```

## Steps

**1. See what the gateway sends today**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaypolicy -o json \
  | jq -r '.items[] | select(.spec.frontend.tracing or .spec.frontend.accessLog)
           | "\(.metadata.name)  tracing=\(.spec.frontend.tracing.backendRef.name // "-")  accessLog.otlp=\(.spec.frontend.accessLog.otlp.backendRef.name // "-")"'
kubectl --context "$KCTX" -n "$GATEWAY_NS" get gateway "$GATEWAY_NAME" -o jsonpath='{.spec.infrastructure.parametersRef}{"\n"}'
```

- **See:**
  - Usually two policies: `tracing` (from the UI setup, to `enterprise-agentgateway-ui-telemetry-collector`) and `access-log-identity` (lab 08).
  - The Gateway's `parametersRef`, or nothing. Step 3 needs this.
- A Gateway has one `frontend.tracing` destination and one access log export. Step 6 puts both on your collector.

**2. Prometheus and Grafana**

- **Run:**

```bash
kubectl --context "$KCTX" get prometheus -A -o jsonpath='{.items[*].spec.serviceMonitorSelector}{"\n"}'
helm upgrade enterprise-agentgateway \
  oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts/enterprise-agentgateway \
  --kube-context "$KCTX" -n "$AGW_ENT_NS" --version "$AGW_ENT_VERSION" --reuse-values \
  -f <(envsubst < manifests/11-agw-monitoring-values.yaml)
helm upgrade "$KAGENT_RELEASE" oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise \
  --kube-context "$KCTX" -n "$KAGENT_NS" --version "$KAGENT_ENT_VERSION" --reuse-values \
  -f <(envsubst < manifests/11-kagent-metrics-values.yaml)
kubectl --context "$KCTX" -n "$AGW_ENT_NS" get servicemonitor,podmonitor
kubectl --context "$KCTX" -n "$AGW_ENT_NS" get configmap -l grafana_dashboard=1
kubectl --context "$KCTX" -n "$KAGENT_NS" get servicemonitor
```

- **See:**
  - ServiceMonitor `enterprise-agentgateway` (controller, port 9092) and PodMonitor `enterprise-agentgateway-proxy` (proxies, port 15020).
  - A dashboard ConfigMap labelled `grafana_dashboard: "1"`.
  - A kagent ServiceMonitor for the controller metrics Service (port 8443, HTTPS).
- In Grafana: the agentgateway dashboard appears; in Prometheus, query `agentgateway_requests_total` and `agentgateway_gen_ai_client_token_usage_sum`.
- If the label selector printed first is not `release: <name>`, set the label your Prometheus selects on in both values files.

**3. Datadog: metrics**

- **Run:**

```bash
helm repo add datadog https://helm.datadoghq.com && helm repo update datadog
kubectl --context "$KCTX" create namespace datadog
kubectl --context "$KCTX" -n datadog create secret generic datadog-secret --from-literal=api-key="$DD_API_KEY"
helm install datadog-agent datadog/datadog --kube-context "$KCTX" -n datadog \
  --set datadog.apiKeyExistingSecret=datadog-secret \
  --set datadog.site="$DD_SITE" \
  --set datadog.otlp.receiver.protocols.grpc.enabled=true \
  --set datadog.otlp.receiver.protocols.grpc.endpoint=0.0.0.0:4317

# Proxy scrape annotation. If step 1 printed a parametersRef, merge spec.deployment from this file
# into that object instead of applying it. Either way, the proxy pods re-roll.
envsubst < manifests/11-datadog-proxy-parameters.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$GATEWAY_NS" patch gateway "$GATEWAY_NAME" --type merge -p \
  '{"spec":{"infrastructure":{"parametersRef":{"group":"enterpriseagentgateway.solo.io","kind":"EnterpriseAgentgatewayParameters","name":"poc-proxy-params"}}}}'
```

- **See:**
  - `kubectl --context "$KCTX" exec -n datadog <agent-pod> -- agent check openmetrics --check-rate` lists an instance tagged `component:proxy`.
  - In Datadog **Metrics > Explorer**: `agentgateway.requests.count`, `agentgateway.gen_ai.token.usage.sum`, filtered by `env:poc`.
- The proxy check needs `use_latest_spec: true`; without it Datadog drops every counter without an error.
- Optional controller metrics: the example's `controller` annotation goes on the controller pod with Helm `podAnnotations` (container name `controller`, port 9092, `use_latest_spec: false`).

**4. Datadog: traces, the documented direct path**

- **Run:**

```bash
envsubst < manifests/11-datadog-tracing-direct.yaml | kubectl --context "$KCTX" apply --dry-run=server -f -
```

- **See:** The policy is valid. Apply it for real only on a test Gateway, or skip to step 5.
- Why not apply it here: it moves the one tracing destination to Datadog, so the agentgateway UI Tracing page and the lab 12 cost dashboard go empty.
- The Datadog OTLP Service is node-local (`internalTrafficPolicy: Local`): every proxy node needs an Agent.

**5. Your collector: one place that fans out** _Unverified_

- **Run:**

```bash
kubectl --context "$KCTX" create namespace "$OTEL_NS"
kubectl --context "$KCTX" -n "$OTEL_NS" create secret generic langsmith-api-key --from-literal=api-key="$LANGSMITH_API_KEY"
kubectl --context "$KCTX" -n "$OTEL_NS" create secret generic splunk-hec-token --from-literal=token="$SPLUNK_HEC_TOKEN"
export KAGENT_COLLECTOR_SVC=$(kubectl --context "$KCTX" -n "$KAGENT_NS" get svc -o name \
  | grep -- '-telemetry-collector$' | head -1 | cut -d/ -f2)
echo "$KAGENT_COLLECTOR_SVC"      # bundled kagent collector, e.g. solo-enterprise-telemetry-collector
helm upgrade --install poc-otel opentelemetry-collector \
  --repo https://open-telemetry.github.io/opentelemetry-helm-charts \
  --kube-context "$KCTX" -n "$OTEL_NS" \
  -f <(envsubst '$AGW_ENT_NS $KAGENT_NS $KAGENT_COLLECTOR_SVC $SPLUNK_HEC_URL $SPLUNK_INDEX' \
        < manifests/11-otel-collector-values.yaml)
kubectl --context "$KCTX" -n "$OTEL_NS" rollout status deploy/poc-otel-opentelemetry-collector
```

- **See:** The collector is ready; its Service `poc-otel-opentelemetry-collector` exposes 4317, 4318 and 14317.
- Remove an exporter from the values file if you do not test that tool; the collector fails to start on a broken exporter.

**6. Point the gateway at the collector**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" delete enterpriseagentgatewaypolicy tracing access-log-identity datadog-tracing --ignore-not-found
envsubst < manifests/11-gateway-telemetry.yaml | kubectl --context "$KCTX" apply -f -
for i in 1 2 3; do
  curl -s -o /dev/null -w '%{http_code}\n' "$GW_URL/v1/chat/completions" \
    -H "Authorization: Bearer $DEV_TOKEN" -H 'Content-Type: application/json' \
    -d '{"model":"standard","messages":[{"role":"user","content":"Say hello"}]}'
done
```

- **See:**
  - `200` three times.
  - agentgateway UI **Tracing**: the three requests (UI still fed, through the collector).
  - Datadog **APM / LLM Observability**: the same spans.
  - LangSmith project: the LLM spans with prompt, tokens and model.
  - Splunk: `index=agentgateway sourcetype=agentgateway:access` returns one event per request, with `user`, `team` and `agw.ai.usage.cost.total` (lab 12 adds prices).
- The name `tracing` is the UI setup guide's policy name; use the names step 1 printed if yours differ.

**7. Point kagent at the collector**

- **Run:**

```bash
helm upgrade "$KAGENT_RELEASE" oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise \
  --kube-context "$KCTX" -n "$KAGENT_NS" --version "$KAGENT_ENT_VERSION" --reuse-values \
  -f <(envsubst < manifests/11-kagent-telemetry-values.yaml)
```

- Then start a new session with any agent from lab 08 and send one message (agents recompile after the controller restarts; a session created before that keeps the old settings).
- **See:**
  - kagent UI **Tracing**: the new turn (still fed, through the collector).
  - Datadog: services `kagent-controller` and the agent's name, with `invoke_agent` and `generate_content` spans.
- Python and Go runtime logs stay on stdout as JSON; collect them with your node log agent, not OTLP.

**8. LangSmith for a bring-your-own agent** _Unverified_

- **Run:**

```bash
kubectl --context "$KCTX" -n "$KAGENT_NS" create secret generic langsmith-api-key --from-literal=api-key="$LANGSMITH_API_KEY"
envsubst < manifests/11-langsmith-egress.yaml | kubectl --context "$KCTX" apply -f -
```

- In the lab 09 Harness, add to `spec.env`: `LANGSMITH_TRACING=true`, `LANGSMITH_ENDPOINT=https://api.smith.langchain.com`, `LANGSMITH_API_KEY=injected-by-gateway`.
- In the lab 09 Agent, add `spec.egressPolicyRefs: [ { name: langsmith } ]`.
- **See:** The BYO agent's runs in LangSmith; `kubectl --context "$KCTX" -n "$KAGENT_NS" get agent <name> -o yaml` shows condition `EgressPoliciesApplied` with reason `Applied`.
- The Substrate egress gateway swaps the placeholder `x-api-key` for the Secret value; the real key never enters the sandbox.

## Check

| Integration | Supported how | Doc | Test in POC |
|---|---|---|---|
| Prometheus + Grafana (gateway) | Helm `monitoring.enabled`: ServiceMonitor, PodMonitor, dashboard ConfigMap | [Export metrics to an external system](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/observability/metrics/external/) | No (documented) |
| Prometheus (kagent) | Helm `controller.metrics.serviceMonitor` | [Metrics (kagent)](https://docs.solo.io/kagent/latest/observability/metrics/) | No (documented) |
| Datadog metrics (gateway) | OpenMetrics Autodiscovery on proxy :15020, `use_latest_spec: true` | [Datadog](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/llm/observability/datadog/) | No (documented) |
| Datadog traces (gateway) | `frontend.tracing` to the Datadog Agent OTLP :4317 | [Datadog](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/llm/observability/datadog/) | Yes, if routed through your collector |
| Datadog traces (kagent) | `config.telemetry` and `config.runtimeDefaults.telemetry` OTLP endpoints | [Tracing (kagent)](https://docs.solo.io/kagent/latest/observability/tracing/) | Yes |
| LangSmith (gateway LLM traces) | Collector `otlphttp` exporter to LangSmith | [LangSmith](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/llm/observability/langsmith/) | No (documented) |
| LangSmith (BYO agents) | Agent self-instruments; EgressPolicy for the LangSmith host | [Egress policies (kagent)](https://docs.solo.io/kagent/latest/agents/egress-policies/) (pattern _Unverified_) | Yes |
| Splunk (access logs) | `accessLog.otlp` to a collector with the `splunk_hec` exporter | Not documented by Solo; see [Export logs to ClickHouse](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/observability/access-logs/export/) for `accessLog.otlp` | Yes |

- **Test in POC: Yes** means _Unverified_: not run by Solo end to end.
- Pass: each tool you use shows step 6 or 7 traffic, and the agentgateway and kagent UIs still show the same traffic.

## Roll back

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" delete enterpriseagentgatewaypolicy gateway-telemetry --ignore-not-found
# Restore the UI tracing policy (Set up the UI guide) and lab 08's identity attributes:
envsubst < manifests/08-15-access-log-identity.yaml | kubectl --context "$KCTX" apply -f -
helm upgrade "$KAGENT_RELEASE" oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise \
  --kube-context "$KCTX" -n "$KAGENT_NS" --version "$KAGENT_ENT_VERSION" --reuse-values \
  --set config.telemetry=null --set config.runtimeDefaults.telemetry=null
helm uninstall poc-otel --kube-context "$KCTX" -n "$OTEL_NS"
kubectl --context "$KCTX" -n "$KAGENT_NS" delete egresspolicy langsmith --ignore-not-found
```

- Datadog: remove the Gateway `parametersRef` (or the annotation you merged), then `helm --kube-context "$KCTX" uninstall datadog-agent -n datadog`.
- Prometheus: `--set monitoring.enabled=false` on the gateway release; `--set controller.metrics.serviceMonitor.enabled=false` on kagent.
- Check the kagent `null` reset with `helm --kube-context "$KCTX" -n "$KAGENT_NS" get values "$KAGENT_RELEASE"` before relying on it; re-set your original values if needed.

## Notes

- One tracing destination per Gateway: anything other than the UI collector empties the UI **Tracing** page and the cost dashboard. That is why the collector exists.
- kagent: setting any `config.telemetry` endpoint replaces the bundled collector default for that signal.
- Prometheus Operator CRDs must be 0.78.0 or later; older CRDs drop `scrapeClassicHistograms` (Helm 3) or fail the upgrade (Helm 4).
- Grafana must load dashboards from `$AGW_ENT_NS` (sidecar search namespace) to pick up the ConfigMap.
- The kagent controller metrics listener is HTTPS with a bearer token; without `prometheusServiceAccount` the scrape gets 403.
- Datadog: `agentgateway.mcp.requests.count` carries tool names in its `resource` tag; review custom metric cardinality before production.
- Traces can carry prompt and completion text. kagent `captureContent` is off by default; decide what may reach LangSmith before step 6.
- Splunk HEC: exporter fields (`token`, `endpoint`, `source`, `sourcetype`, `index`) follow the OpenTelemetry contrib `splunk_hec` exporter. _Unverified._
- The `team` attribute maps two Entra groups to names; lab 12 uses the same mapping for budgets.

## References

- [Datadog (agentgateway)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/llm/observability/datadog/)
- [LangSmith (agentgateway)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/llm/observability/langsmith/)
- [Export metrics to an external system (agentgateway)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/observability/metrics/external/)
- [Export logs to ClickHouse (agentgateway)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/observability/access-logs/export/)
- [Observability stack (agentgateway)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/observability/otel-stack/)
- [Set up the UI (agentgateway)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/ui/setup/)
- [Tracing (kagent)](https://docs.solo.io/kagent/latest/observability/tracing/)
- [Metrics (kagent)](https://docs.solo.io/kagent/latest/observability/metrics/)
- [Telemetry pipeline (kagent)](https://docs.solo.io/kagent/latest/observability/telemetry-pipeline/)
- [Egress policies (kagent)](https://docs.solo.io/kagent/latest/agents/egress-policies/)
- Datadog Kubernetes example: `examples/datadog/kubernetes` in the agentgateway repository (github.com/agentgateway/agentgateway)
