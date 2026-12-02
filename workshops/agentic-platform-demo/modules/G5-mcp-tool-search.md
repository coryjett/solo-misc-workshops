# G5 · Tool search: hundreds of tools without filling the context

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G4](G4-token-flow-obo.md) · Next: [G6](G6-mcp-guardrail-service.md)
<!-- nav:end -->

**Area:** MCP · **Time:** 5 min

## Framing

- Every tool schema lands in the model's context on every turn, before anyone asks anything.
- With hundreds of tools that costs tokens and makes picking the right tool harder.
- Next: agents that look tools up on demand, with the same rules still applied.

**Proves:** Agents see two tools (`get_tool`, `invoke_tool`) instead of every schema, so big catalogs don't fill the context.

- Team rules and guardrails still apply to what they find and call.
- Adapted from the workshop's [MCP tool mode lab](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/blob/main/labs/mcp/mcp-tool-mode-search.md).

**Needs:** [S0](S0-preflight.md). Same three systems as [G1](G1-mcp-per-team-tools.md) at a separate path, localhost:8081/search/mcp.

## Steps

**1. List tools in search mode**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
export MCP_URL=$GW_URL/search/mcp
./scripts/mcp.py eng-dev list
```
- **See:** two tools only: `get_tool` and `invoke_tool`.

**2. Same user on /mcp**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
MCP_URL=$GW_URL/mcp ./scripts/mcp.py eng-dev list
```
- **See:** all six available tools on the standard endpoint. Search mode hides unused tool definitions.

**3. Look up one tool**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call get_tool '{"name":"records_lookup_customer"}'
```
- **See:** the detailed schema for one tool. Agents can discover capabilities on demand.

**4. Search with a partial name**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py sales-dev call get_tool '{"name":"customer"}'
```
- **See:** the miss response lists only permitted tools. The agent recovers without guessing invalid names.

**5. Call a tool through invoke_tool**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call invoke_tool \
  '{"name":"records_lookup_customer","arguments":{"customer_id":"C-1001"}}'
```
- **See:** redacted personal data. Policy filters output before delivery.

**6. Try a delete through invoke_tool**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call invoke_tool \
  '{"name":"records_delete_customer_record","arguments":{"customer_id":"C-1001"}}'   # blocked
```
- **See:** the delete attempt is blocked by policy rules. Unauthorized actions are strictly prevented.

**7. Invoke a records tool as sales-dev**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py sales-dev call invoke_tool \
  '{"name":"records_lookup_customer","arguments":{"customer_id":"C-1001"}}'   # refused
```
- **See:** HTTP 400 `unknown resource`. Not sales-dev's tool.

**8. Same thing in the UI**

- **Go to:** Terminal 1 (lab folder).
- **Run:** `./scripts/inspector.sh eng-dev http://localhost:8081/search/mcp`
- **Go to:** MCP Inspector (http://127.0.0.1:6274).
- **Click:** **Connect**
- **Click:** **Tools** > List
- **See:** two tools.
- **Type:** `name` `records_lookup_customer`, then run `get_tool`.
- **Go to:** Solo UI (http://localhost:8082).
- **Point:** **Policies**: `tool-search-authz`, `tool-search-guardrails`.
- **Point:** **Tracing** (5m).
- **See:** `get_tool` and `invoke_tool` rows. The calls from the steps above.

**9. The config**

- **Go to:** your editor: `gateway/44-tool-search.yaml`.
- **See:** `toolMode: Search` on the backend.
- Same team rules as G1, same guardrails as G3, same on-behalf-of as G4.

## Say

- Search mode pays only for the tools used.
- The gateway still decides who may find and call what.
- A miss tells the agent what it may use, so it recovers without guessing. The workshop also has a Code mode (run_code in a sandboxed JS runtime) for chaining calls.

## Don't claim

- Semantic or fuzzy search: `get_tool` matches tool names, and a miss returns the allowed list.
- That it removes the need for authorization: it does not, the same team rules apply.
- Stateless session routing with several targets: on v2026.11.1 it fails with "unknown service get", so this lab uses stateful sessions.

## Cleanup

None: the config is part of the lab; the module only lists, looks up and calls tools (the delete is blocked).

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G4](G4-token-flow-obo.md) · Next: [G6](G6-mcp-guardrail-service.md)
<!-- nav:end -->
