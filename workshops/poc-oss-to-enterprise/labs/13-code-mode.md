# 13 · MCP Code Mode

The same tools, exposed as one scriptable `run_code` tool, measured against the standard tool list.

**Type:** Do · **Time:** 60 min · **Proves:** Fewer round trips and less context, measured

## Goal

- Expose the lab 05 MCP servers in four tool modes on one backend field, `spec.entMcp.toolMode`:
  - `Standard`: every authorized tool schema on `tools/list`.
  - `Search`: two meta tools, `get_tool` and `invoke_tool`.
  - `Code`: one `run_code` tool whose description holds a typed JavaScript API; the gateway runs the script.
  - `CodeSearch`: `get_tool` returns one tool's typed API; `run_code` runs the script.
- Measure the same task in Standard and Code mode: `tools/list` size, model round trips, tokens.
- Success: a table with those three numbers per mode, from your own task.

## Before you start

- Labs 04, 05 and 08 done: Entra tokens, the lab 05 sample tools (`mcp-server-everything`, `petstore`), models through the gateway.
- `DEV_TOKEN` from lab 04 step 5.
- Optional, for round trips and tokens: Claude Code pointed at the gateway (lab 14 step 2), or a kagent agent on the `claude` or `codex` harness.
- `source env.sh`. This lab uses `GATEWAY_NS`, `GATEWAY_NAME`, `GW_URL`, `ENTRA_ISSUER` and `TOOLS_NS` from it. No new variables. Load the helpers:

```bash
. manifests/05-mcp-helpers.sh
. manifests/13-measure.sh
```

## Steps

**1. Four modes, same servers**

- **Run:**

```bash
envsubst < manifests/13-code-mode.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaybackend cm-standard cm-search cm-code cm-codesearch
```

- **See:** Four backends, `Accepted`. The only differences are `toolMode` and `codeMode`.
- `codeMode` is rejected at admission unless `toolMode` is `Code` or `CodeSearch`.

**2. What each mode puts in front of the model**

- **Run:**

```bash
cm_compare "$DEV_TOKEN"
```

- **See:** One row per mode:
  - `standard`: every tool from both servers.
  - `search`: 2 tools (`get_tool`, `invoke_tool`), the smallest list.
  - `code`: 1 tool (`run_code`). Its description carries the typed API for every authorized tool, so it is not small.
  - `codesearch`: 2 tools (`get_tool`, `run_code`); the API is fetched per tool.
- Record bytes per mode. The token column is bytes divided by 4, a rough estimate.

**3. The typed API in Code mode**

- **Run:**

```bash
cm_api "$DEV_TOKEN" | head -40
```

- **See:** TypeScript-style signatures, one `async function` per tool, with field descriptions as comments.
- Tools the caller may not use are left out of the description, and a script calling one is refused.

**4. One script, several tool calls, one result**

- **Run:**

```bash
# Use the function names exactly as step 3 printed them; with two targets they carry the target prefix.
cm_run "$DEV_TOKEN" 'const a = await everything_echo({message: "first"});
const b = await everything_echo({message: "second, after " + JSON.stringify(a).length + " chars"});
({a, b})'
```

- **See:** One `success` object holding both results. The model sees only what the script returns.
- If step 3 shows other names (server versions differ), use those.
- A broken script comes back as `{"error": {"message": ..., "diagnostic": ...}}`, and the session stays usable.

**5. The limits**

- **Run:**

```bash
cm_run "$DEV_TOKEN" 'for (let i = 0; i < 25; i++) { await everything_echo({message: "n" + i}); } "done"'
cm_run "$DEV_TOKEN" 'while (true) {}'
```

- **See:**
  - The first fails at call 21: at most 20 upstream tool calls per `run_code`.
  - The second fails on CPU time (`cpuTimeout`, 1s here).
- Fixed: 4 MiB memory and 256 KiB stack per run. Configurable: `timeout` (wall clock, default 60s) and `cpuTimeout` (default 1s).

**6. Measure a real task: Standard against Code**

- Pick one task your developers or agents run that needs several tool calls. Example with the sample tools: "List the pets in the petstore, then fetch each of the first five by ID and return their names and tags."
- Keep the task read-only: these test backends do not carry the lab 05 guardrails, and petstore has a delete operation.
- **Run** (Claude Code with its models through the gateway, lab 14 step 2; one fresh session per run):

```bash
for m in standard code; do
  jq -n --arg url "$GW_URL/cm/$m" --arg auth "Bearer $DEV_TOKEN" \
    '{mcpServers: {cm: {type: "http", url: $url, headers: {Authorization: $auth}}}}' > "cm-$m.mcp.json"
done
TASK="List the pets in the petstore, then fetch each of the first five by ID and return their names and tags."
for m in standard code; do
  for run in 1 2 3; do
    claude -p "$TASK" --mcp-config "cm-$m.mcp.json" --strict-mcp-config \
      --allowedTools "mcp__cm" --output-format json > "cm-$m-$run.json"
  done
done
for m in standard code; do
  echo "$m"; jq -s 'map({turns: .num_turns, input: .usage.input_tokens, output: .usage.output_tokens})' cm-$m-*.json
done
```

- **See:** Per run, the number of model turns and the input and output tokens. Expect fewer turns and fewer input tokens in Code mode for multi-step tasks.
- `--strict-mcp-config` keeps any other MCP servers you configured out of the comparison.
- Check the flags against `claude --help` for your Claude Code version.
- Run three times per mode; models vary run to run.

**7. Cross-check at the gateway**

- **Run** (Prometheus from lab 11, over the window of each batch of runs):

```bash
# Tokens the model used, by direction:
#   sum by (gen_ai_token_type) (increase(agentgateway_gen_ai_client_token_usage_sum[15m]))
# Upstream MCP calls per mode (route label = the code-mode-test route; check the exact metric name on :15020/metrics):
#   sum by (route, method) (increase(agentgateway_mcp_requests_total[15m]))
kubectl --context "$KCTX" -n "$GATEWAY_NS" port-forward deploy/"$GATEWAY_NAME" 15020:15020 &
curl -s localhost:15020/metrics | grep -E '^agentgateway_(mcp_requests|gen_ai_client_token_usage_sum)' | head
```

- **See:** The gateway's own count of model tokens and MCP requests. In Code mode, the client makes one `tools/call` (`run_code`) while the gateway makes the upstream calls.
- With a kagent agent on the `claude` or `codex` harness, the runtime also reports `gen_ai_invoke_agent_inference_calls` and `gen_ai_invoke_agent_tool_calls` per turn (kagent "Metrics" page). Other runtimes do not report these two.

**8. Record the result**

| Measure | Standard | Code | How |
|---|---|---|---|
| `tools/list` bytes | | | step 2 |
| Model turns per task (median of 3) | | | step 6 `num_turns` |
| Input tokens per task (median of 3) | | | step 6 `usage`, step 7 gateway metric |
| Output tokens per task (median of 3) | | | step 6 `usage`, step 7 gateway metric |
| Task answered correctly | | | read the answer |

## Check

- Step 2 shows one `run_code` tool in Code mode and every tool in Standard mode.
- Step 4 returns two tool results from one `run_code` call.
- Step 8 is filled in from your own task, with three runs per mode.

## Roll back

```bash
envsubst < manifests/13-code-mode.yaml | kubectl --context "$KCTX" delete -f - --ignore-not-found
rm -f cm-standard.mcp.json cm-code.mcp.json cm-standard-*.json cm-code-*.json
```

## Notes

- Code mode runs scripts in an embedded, in-process JavaScript runtime (QuickJS). The docs state it is not yet a fully sandboxed runtime with per-session credentials, filesystem and network.
- Every upstream call a script makes goes through the same tool access rules and MCP guardrails as a direct `tools/call`. A rejected call throws inside the script.
- Guardrails run on the upstream calls, not on `run_code` itself. Policies that inspect `mcp.tool.name` see the real tool names.
- Code mode helps most when a task chains several calls and only a small result matters. For one call per task, Standard is simpler.
- A large catalog makes the Code mode description large too. That is the case for `CodeSearch`.
- Known limitation on v2026.11.1 (seen in Solo's own lab): Search mode with `sessionRouting: Stateless` and several targets fails `get_tool` ("unknown service get"). This lab keeps the default (Stateful). Test Stateless separately if you need it.
- The Kubernetes how-to pages for tool modes may not be published for 2026.11.1 yet. The standalone "Tool modes" page explains the modes; the API is the same field on `EnterpriseAgentgatewayBackend`.
- Step 6 uses Claude Code flags (`--mcp-config`, `--strict-mcp-config`, `--allowedTools`) and its JSON output fields (`num_turns`, `usage`) as Anthropic documents them. _Unverified._
- The `.mcp.json` files hold a bearer token; delete them after the test (Roll back).
- For production parity, attach the lab 05 tool access and guardrail policies to the `cm-*` backends too.

## References

- [Tool modes (standalone)](https://docs.solo.io/agentgateway/standalone/2026.11.1/documentation/mcp/tool-mode/)
- MCP tool modes, Code mode, Code and search mode, Search mode (Kubernetes, 2026.11.1; title only, see Notes)
- [Control access to tools](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/tool-access/)
- [Metrics (kagent)](https://docs.solo.io/kagent/latest/observability/metrics/)
- [Agent harness (kagent)](https://docs.solo.io/kagent/latest/agents/agent-harness/)
