# G3 · Guardrails on tool calls: block destructive tools, mask PII

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G2](G2-mcp-down-scoped-saas.md) · Next: [G4](G4-token-flow-obo.md)
<!-- nav:end -->

**Area:** MCP · **Time:** 4 min

## Framing

- Companies fear AI tools accidentally deleting critical data or exposing private information.
- Those checks belong outside the model, where a clever prompt cannot talk its way past them.
- Next: a destructive tool blocked and personal details masked, even for an authorized user.

**Proves:** Platform rules no tool may break: destructive tools blocked for everyone, personal data masked in results.

**Needs:** [S0](S0-preflight.md).

## Steps

**1. Look up a customer**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
export MCP_URL=$GW_URL/mcp
./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1001"}'
```
- **See:** sensitive fields like DOB and phone are redacted. Masking occurs before data reaches the client.

**2. Try a delete**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call records_delete_customer_record '{"customer_id":"C-1001"}'
```
- **See:** a policy violation error. Destructive tools remain unavailable for this user.

**3. Same thing in the UI**

- **Go to:** Terminal 1 (lab folder).
- **Run:** `./scripts/inspector.sh eng-dev http://localhost:8081/mcp`
- **Go to:** MCP Inspector (http://127.0.0.1:6274).
- **Click:** **Connect**
- **Type:** `customer_id` `C-1001` (or `C-1002`), then run `records_lookup_customer`.
- **Point:** the masked fields.
- **Go to:** Solo UI (http://localhost:8082).
- **See:** `mcp-guardrails` under **Policies**. The policy behind steps 1 and 2.

**4. The policy file**

- **Go to:** your editor: `gateway/22-guardrails.yaml`.
- **See:** the delete block and the DOB and phone masking from steps 1 and 2.

## Say

- Masking happens on the response, before the data reaches the AI client or the model.

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G2](G2-mcp-down-scoped-saas.md) · Next: [G4](G4-token-flow-obo.md)
<!-- nav:end -->
