# R6 · The audit trail

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [R4](R4-registry-publish-to-gateway.md) · Next: [D1](D1-agentdesktop.md)
<!-- nav:end -->

**Area:** Registry · **Time:** 4 min

## Framing

- Auditors require clear records of who accessed data and what actions occurred.
- Reconstructing decision chains from disparate logs is time-consuming and incomplete.
- Next: one trail from who the registry allowed or refused to every call that followed.

**Proves:** Every registry decision and every gateway call has a name on it.

**Needs:** [S0](S0-preflight.md). Works anywhere in a chain.

- Reset seeds the registry decisions (submits and approvals); the first step adds a refused read and a fresh tool call.
- If [R3](R3-registry-approval.md) or [R4](R4-registry-publish-to-gateway.md) ran earlier, their rows show too.

## Steps

**1. Send fresh traffic**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./modules/traffic.sh
```
- **See:** tool calls, including a customer lookup, and eng-dev trying to open a sales agent in the registry.

**2. Show the latest registry decisions**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
are_audit 15
```
- **See:** one row per decision: who, the access asked for (`view`, `manage`, `approve`), allowed or denied, and the item.
- **Point:** eng-dev, `view`, `denied`, `account-insights-assistant`: the refused read from step 1.
- **Point:** `approve` rows by approver or admin, and `manage` rows for the developers who submitted.

**3. Find the lookup in the trace**

- **Go to:** Solo UI (http://localhost:8082).
- **Click:** **Tracing**
- **Pick:** time range: `15m`
- **Type:** `lookup_customer` in the search.
- **Click:** a `tools/call` row.
- **See:** end user, tool, route.

## Say

- The registry records every authorization decision, allowed and denied, and exports it over OpenTelemetry, like the gateway's traces.
- Here the records land in the registry's bundled ClickHouse; production adds a SIEM as a forwarding target.

## Don't claim

- Registry records are access decisions, not a change log: no request content and no separate deploy or publish event.
- A record names the user by id (the token's `sub`); `are_audit` maps this lab's fixed user ids to names.

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [R4](R4-registry-publish-to-gateway.md) · Next: [D1](D1-agentdesktop.md)
<!-- nav:end -->
