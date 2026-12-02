# R0 · agentregistry open source: build, publish, discover

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [X2](X2-ext-authz-policy-engine.md) · Next: [R1](R1-registry-catalog.md)
<!-- nav:end -->

**Area:** Registry · **Time:** 6 min

## Framing

- MCP servers, agents, skills and prompts are scattered across npm, PyPI, container images and Git repos.
- Nobody knows which versions are trusted or how to wire them into an AI client.
- Next: the open-source workflow: scaffold a skill, publish it, find it, and point a client at the registry.

**Proves:** The open-source registry and its CLI cover the path from a scaffolded skill to a published, discoverable catalog entry and a client config, all from files.

**Needs:** [S0](S0-preflight.md). Terminal 1, and the registry UI as `admin` for step 3.

## Steps

**1. What the registry holds**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
as_user admin
arctl get agents
arctl get mcps
arctl get skills
```
- **See:** the same catalog as the UI, from the CLI: agents, MCP servers and skills with tag and description. `arctl get prompts` lists prompts.

**2. Scaffold a skill**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
arctl init skill release-notes --description "Summarise a changelog into release notes" --output-dir /tmp/arctl-demo
ls /tmp/arctl-demo/release-notes
```
- **See:** a skill project: `SKILL.md`, `skill.yaml`, `references/`, `scripts/`, `assets/`. `arctl init agent` and `arctl init mcp` scaffold agents and MCP servers the same way.

**3. Publish it and find it**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
arctl apply -f /tmp/arctl-demo/release-notes/skill.yaml
arctl get skill release-notes
```
- **See:** `Skill/release-notes (latest) created`, then the entry with its description.
- **Go to:** registry UI (http://localhost:12121/are/) as `admin`: **Catalog**.
- **Type:** `release-notes` in the search.
- **See:** the new skill card. One publish, visible in the CLI, the UI and the REST API.

**4. Point an AI client at the registry**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
(cd /tmp/arctl-demo && arctl configure cursor && cat .cursor/mcp.json)
```
- **See:** `Configured Cursor AI Editor` and a project-level `.cursor/mcp.json` that points the client at the registry's MCP endpoint. `arctl configure` also supports `claude-code`, `vscode` and `kiro`.

## Say

- Open source under Apache 2.0: a CLI, a web UI and a REST API over one catalog of MCP servers, agents, skills and prompts.
- Runs locally with Docker Compose or on Kubernetes with Helm; the same `arctl apply -f` works from a laptop or a CI pipeline.
- Pairs with agentgateway: deploying an MCP server from the registry configures gateway routing ([R4](R4-registry-publish-to-gateway.md) shows it).

## Don't claim

- This lab runs the Enterprise build. Team access policies ([R2](R2-registry-team-scoping.md)), approval requests ([R3](R3-registry-approval.md)) and the audit trail ([R6](R6-audit-trail.md)) come from it; check the open-source docs before promising them.
- The registry MCP endpoint that `arctl configure` points at (port 21212) is not running in this lab: show the file, not a live client connection.

## Cleanup

```bash
arctl delete skill release-notes --all-tags
rm -rf /tmp/arctl-demo
```
- Removes the published skill and the scaffolded project.

<!-- nav:start -->
[All modules](README.md) · [Registry](README.md#registry) · Previous: [X2](X2-ext-authz-policy-engine.md) · Next: [R1](R1-registry-catalog.md)
<!-- nav:end -->
