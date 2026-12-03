# G2 · Down-scoped SaaS tools (mail and code-hosting stand-ins)

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G1](G1-mcp-per-team-tools.md) · Next: [G3](G3-mcp-guardrails.md)
<!-- nav:end -->

**Area:** MCP · **Time:** 8 min

## Framing

- Users need access to specific data slices, not entire enterprise systems.
- Applying granular permission rules to external services is difficult and error-prone.
- Next: the same mail and code servers, a different slice for each person.

**Proves:** One mail/files/meetings server and one code-hosting server, each user gets a different slice: mail off for some, read-only for others.

**Needs:** [S0](S0-preflight.md).

## Steps

**1. List admin's tools**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
export MCP_URL=$GW_URL/frontdoor/mcp
./scripts/mcp.py admin list
```
- **See:** the full set of sixteen tools. No restrictions apply to this identity.

**2. List eng-dev's tools**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev list
```
- **See:** thirteen tools, with read mail access. Send mail and merge actions are hidden.

**3. List sales-dev's tools**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py sales-dev list
```
- **See:** nine tools, without any mail access. Code repositories remain strictly read only.

**4. List the auditor's tools**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py auditor list
```
- **See:** 5 tools. Code read-only, no mail server at all.

**5. Try send_mail as sales-dev**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py sales-dev call workiq_send_mail \
  '{"to":"x@example.com","subject":"s","body":"b"}'   # refused
```
- **See:** HTTP 400 `unknown resource`. For sales-dev the tool does not exist.

**6. Try a merge as eng-dev**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call github_merge_pull_request \
  '{"repo":"data-pipeline","number":1}'   # refused
```
- **See:** the same refusal. eng-dev can open PRs, not merge them.

**7. Create an issue as eng-dev**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call github_create_issue \
  '{"repo":"data-pipeline","title":"Flaky test"}'
```
- **See:** `CREATED`. Writes the policy allows go through.

**8. Same thing in the UI**

- **Go to:** Terminal 1 (lab folder).
- **Run:** `./scripts/inspector.sh sales-dev http://localhost:8081/frontdoor/mcp`
- **Go to:** MCP Inspector (http://127.0.0.1:6274).
- **Click:** **Connect**
- **Click:** **Tools** > List
- **See:** 9 tools, no mail.
- **Go to:** Terminal 1 (lab folder).
- **Run:** Ctrl-C, then `./scripts/inspector.sh eng-dev http://localhost:8081/frontdoor/mcp`
- **Go to:** MCP Inspector (http://127.0.0.1:6274).
- **Click:** **Connect**
- **Click:** **Tools** > List
- **See:** 13 tools.
- **Go to:** Solo UI (http://localhost:8082).
- **Point:** **Policies**: `frontdoor-mcp-tool-authz`.
- **Point:** **Tracing** (5m).
- **See:** the `tools/call` rows for create_issue. Step 7's call, logged by the gateway.

**9. The policy file**

- **Go to:** your editor: `gateway/50-frontdoor-mcp.yaml`.
- **See:** four CEL lines on group, server and tool name.

## Say

- "Mail disabled for this group" is one line of policy.
- These are stand-ins; in production the target is the real remote server (M365, GitHub, a data vendor). Same policy, different host.

## Don't claim

- Per-user OAuth to third-party servers (each user consents once per vendor) is the Connectors feature in agentgateway Enterprise (2026.11.1 and later). This lab does not set it up: describe it, point to the Connectors docs, do not demo it here.

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [MCP](README.md#mcp) · Previous: [G1](G1-mcp-per-team-tools.md) · Next: [G3](G3-mcp-guardrails.md)
<!-- nav:end -->
