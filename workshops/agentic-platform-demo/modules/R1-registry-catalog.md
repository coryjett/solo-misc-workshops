# R1 · What exists: the catalog

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [R0](R0-registry-open-source-workflow.md) · Next: [R2](R2-registry-team-scoping.md)
<!-- nav:end -->

**Area:** Registry · **Time:** 6 min

## Framing

- Companies lack visibility into all agents and tools running in their environment.
- Owners and data classes are scattered across teams and spreadsheets.
- Next: the catalog with owners, data classes and what depends on what.

**Proves:** One place knows every agent, MCP server and model, who owns it and what data it touches.

**Needs:** [S0](S0-preflight.md). Registry tab as admin.

## Steps

**1. Search the catalog**

- **Go to:** registry UI (http://localhost:12121/are/) as `admin`.
- **Click:** **Catalog**
- **Type:** `team:engineering` in the search, then `data:restricted`.
- **See:** engineering and restricted-data items.

**2. What an agent is made of**

- **Go to:** stay in the registry UI (http://localhost:12121/are/) as `admin`.
- **Click:** **incident-triage** > **Agent Composition**
- **See:** prompt, skill pinned to a commit, MCP servers.

**3. Who depends on a tool server**

- **Go to:** stay in the registry UI (http://localhost:12121/are/) as `admin`.
- **Click:** **data-masking-mcp** > **Used by Agents**
- **See:** the dependency view: the blast radius.

## Say

- One catalog answers "who owns this, and what breaks if it changes".

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [R0](R0-registry-open-source-workflow.md) · Next: [R2](R2-registry-team-scoping.md)
<!-- nav:end -->
