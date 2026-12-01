# P2 · Observability: one view of MCP, A2A and LLM traffic

<!-- nav:start -->
[All modules](README.md) · [Platform](README.md#platform) · Previous: [P1](P1-platform-on-kubernetes.md) · Next: [G1](G1-mcp-per-team-tools.md)
<!-- nav:end -->

**Area:** Platform · **Time:** 5 min

## Framing

- Debugging AI interactions is difficult when logs are scattered across systems.
- Lacking a unified view makes it hard to trace request outcomes accurately.
- Next: one view of tool, agent and model traffic: who called what, and the outcome.

**Proves:** Every hop is logged and traced with the caller, the tool or agent, and the outcome.

**Needs:** [S0](S0-preflight.md). Works anywhere in a chain: the first step sends its own traffic.

## Steps

**1. Send fresh traffic**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./modules/traffic.sh
```
- **See:** fresh MCP, A2A and LLM traffic.
- Skip it if you just ran other modules.

**2. The live log**

- **Go to:** Terminal 2 (live log).
- **See:** one line per hop: `protocol=a2a|mcp|llm`, method, outcome, user, groups, trace id.
- This is the live log from S0.

**3. Routes**

- **Go to:** Solo UI (http://localhost:8082).
- **Click:** **Routes**
- **See:** every agent and tool server is a governed route, with p95 latency.

**4. Tracing**

- **Go to:** stay in the Solo UI (http://localhost:8082).
- **Click:** **Tracing**
- **Pick:** time range: `5m`
- **See:** rows for the traffic you just generated.
- MCP rows: `initialize`, `tools/list`, `tools/call`.
- LLM: `POST /v1/chat/completions`.
- A2A: `POST /a2a/agent-a/*`.
- **Click:** one row.
- **See:** its payload and trace id.

**5. Dashboard**

- **Go to:** stay in the Solo UI (http://localhost:8082).
- **Click:** **Dashboard**
- **See:** tool requests, token usage by model, totals.

## Say

- Logs and traces export over OpenTelemetry to the customer's own stack (Grafana, Splunk, Datadog).

## Don't claim

- Refusals (403s) show in the terminal log, not as errors in the UI. Show denials in Terminal 2.

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [Platform](README.md#platform) · Previous: [P1](P1-platform-on-kubernetes.md) · Next: [G1](G1-mcp-per-team-tools.md)
<!-- nav:end -->
