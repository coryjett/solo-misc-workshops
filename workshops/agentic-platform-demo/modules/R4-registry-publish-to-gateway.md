# R4 · Publish an MCP server to the gateway, self-service

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [R3](R3-registry-approval.md) · Next: [R6](R6-audit-trail.md)
<!-- nav:end -->

**Area:** Registry · **Time:** 6 min

## Framing

- Publishing new tools usually requires waiting for platform team tickets and delays.
- Self-service publishing risks bypassing essential security and governance policies entirely.
- Next: an approved server becomes a governed gateway route, self-service.

**Proves:** An approved server gets a governed endpoint without a platform ticket; the platform policy attaches itself.

**Needs:** [S0](S0-preflight.md). Admin window.

**Changes state:** publishes customer-records-mcp. Once per reset.

## Steps

**1. Copy the access rule**

- **Go to:** Terminal 1 (lab folder).
- **Run:** `pbcopy < catalog/gateway/access-rule.txt`
- **See:** no output. The access rule is now on the clipboard for step 2.

**2. Deploy from the registry**

- **Go to:** registry UI (http://localhost:12121/are/) as `admin`.
- **Click:** **Catalog** > **customer-records-mcp** > **Deploy**
- **Pick:** Runtime: `mcp-gateway` (already selected)
- **Type:** Deployment Name `customer-records-mcp` (replace the generated name; Cleanup deletes this name)
- **Type:** Path Suffix `/records`
- **Click:** **+ Add Policy**
- **Pick:** Policy Type **MCP Authorization**, Action **Allow** (the defaults)
- **Type:** Match Expressions (CEL): paste.
- **Click:** **Deploy MCP Server**
- **See:** the **Instances** page lists `customer-records-mcp`.
- **Go to:** Solo UI (http://localhost:8082).
- **Point:** **Routes**: the new `/registry/records` route.
- **See:** **Policies**: `registry-backends-platform` now Active. A new route and backend.

**3. eng-dev's tools**

- **Go to:** Terminal 1 (lab folder).
- **Run:** `./scripts/inspector.sh eng-dev http://localhost:8081/registry/records`
- **Go to:** MCP Inspector (http://127.0.0.1:6274).
- **Click:** **Connect**
- **See:** 3 tools.
- **Type:** `customer_id` `C-1001`, then run `lookup_customer`.
- **See:** DOB and phone masked.

**4. sales-dev's tools**

- **Go to:** Terminal 1 (lab folder).
- **Run:** Ctrl-C, then `./scripts/inspector.sh sales-dev http://localhost:8081/registry/records`
- **Go to:** MCP Inspector (http://127.0.0.1:6274).
- **Click:** **Connect**
- **See:** 0 tools. eng-dev gets 3 tools, sales-dev 0.

## Say

- The platform team built the gateway once; every publish after is self-service.

## Don't claim

- The instance shows "pending" while it serves (status reporting gap for the Virtual runtime, not the data path).
- That the route is instant: on agentregistry 2026.11.0 it can take about a minute. If the inspector still gets 404 after that and `arctl get deployment default/customer-records-mcp -o yaml` shows `InvalidTarget`, run `as_user admin; arctl apply -f catalog/gateway/10-customer-records-mcp.yaml` and wait another minute.

## Cleanup

```bash
as_user admin; arctl delete deployment default/customer-records-mcp
```
- Removes the route, backend and policy it created.

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [R3](R3-registry-approval.md) · Next: [R6](R6-audit-trail.md)
<!-- nav:end -->
