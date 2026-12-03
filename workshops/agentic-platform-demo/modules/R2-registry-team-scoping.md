# R2 · Who sees what in the catalog

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [R1](R1-registry-catalog.md) · Next: [R3](R3-registry-approval.md)
<!-- nav:end -->

**Area:** Registry · **Time:** 3 min

## Framing

- Teams need to see only resources relevant to their specific work.
- Everyone seeing everything is noise, and a risk when entries describe sensitive data.
- Next: two developers, two different catalogs.

**Proves:** Teams see and submit only their own items, plus read the shared platform items.

**Needs:** [S0](S0-preflight.md). Incognito window on http://localhost:12121/are/, signed in as eng-dev (password `eng-dev`).

## Steps

**1. eng-dev's catalog**

- **Go to:** registry UI (http://localhost:12121/are/) as `eng-dev`.
- **Click:** **Catalog**
- **See:** engineering and shared items only, no sales items. No sales agents in eng-dev's catalog.

**2. Every persona at once (optional)**

- **Go to:** Terminal 1 (lab folder).
- **Run:** `./scripts/who-sees-what.sh`
- **See:** for each persona (admin, auditor, eng-dev, sales-dev), the agents, MCP servers, models, skills and prompts it can see.

## Say

- Scoping is one RBAC policy per team: it matches the identity-provider group and the item's `team` label (`policies/teams.yaml`). A new team item needs only the label, not a policy edit.

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [R1](R1-registry-catalog.md) · Next: [R3](R3-registry-approval.md)
<!-- nav:end -->
