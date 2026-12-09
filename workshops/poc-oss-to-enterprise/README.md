# POC walkthrough: open source agentgateway and kagent to Solo Enterprise

A proof-of-concept walkthrough for a platform team that already runs open source agentgateway and kagent on Kubernetes (EKS assumed) with Microsoft Entra ID as its identity provider. You follow it in your own environment, at your own pace; Solo supports by email.

**Versions:** Solo Enterprise for agentgateway `v2026.11.1`, Solo Enterprise for kagent `2026.11.2` (on Agent Substrate). Open source starting points: agentgateway `v1.8.x`, kagent `v1.0.x` or `v0.10.x`.

## How to use it

- Copy [`env.example`](env.example) to `env.sh`, fill in your values, and `source env.sh` before every part. It holds every variable that more than one part uses.
- A part that adds its own variables lists them under **Before you start**. Add them to `env.sh` too, so later parts see them.
- Each part: **Goal**, **Before you start**, numbered **Steps** (each with **Run** and **See**), **Check** (the success criterion it proves), **Roll back**, **Notes** (gotchas), **References**.
- Part 07 is reading and design material; part 11 is a short demo.
- Manifests live in [`manifests/`](manifests/) with `${VARIABLES}`. Apply them with `envsubst < file | kubectl --context "$KCTX" apply -f -`, or render them into your GitOps repo.
- Every `kubectl` command passes `--context "$KCTX"` and every `helm` command passes `--kube-context "$KCTX"`. The `kagent` CLI, `kubectl ate` and the exported `install.sh` in part 02 have no context flag; part 02 says when to check the current context.
- **After part 03, Argo CD owns the Helm releases.** Later parts show `helm upgrade --reuse-values` so each change is easy to read. With Argo CD, put the same values in that release's values file in Git and merge the change instead, or Argo CD reverts it. New objects that a part applies with `kubectl` belong in `config/` in Git for the same reason.
- **What has been run and what has not.** Every manifest was checked against the product's published API schemas for these versions. The migration path of parts 01 and 02 runs end to end on a kind cluster in CI ([`test/`](test/), weekly and on change): open source agentgateway v1.8.1 to Enterprise v2026.11.1 with both cutovers, and open source kagent 1.0.1 to Enterprise 2026.11.2 with agents exported and re-applied. Steps marked _Entra tenant_ need your real tenant and were checked against the product docs only. Anything a part marks _Unverified_ has not been run by Solo: treat it as the first thing to test in your environment, and tell us what you see.
  - Entra tenant setup in parts 04 to 06 is described as the end state needed, not as steps, because it was not run against a real tenant.

## Parts

| Part | Proves | Needs |
|---|---|---|
| [00 · Inventory and back up what you run today](labs/00-inventory-and-backup.md) | Safe starting point | - |
| [01 · Migrate agentgateway to Enterprise](labs/01-agentgateway-migrate.md) | Existing routes and policies keep working on Enterprise | 00 |
| [02 · Migrate kagent to Enterprise on Agent Substrate](labs/02-kagent-migrate.md) | Agents re-created on Enterprise; Substrate on EKS | 00 |
| [03 · Run it from Git (Argo CD)](labs/03-gitops.md) | Repeatable, reviewable installs and changes | 01, 02 |
| [04 · Sign in with Entra ID](labs/04-entra-sign-in.md) | Gateway and kagent accept Entra tokens; access by group | 01, 02 |
| [05 · MCP servers through the gateway](labs/05-mcp-through-the-gateway.md) | One governed MCP endpoint; tools by group; developers connect without handling tokens | 04 |
| [06 · On-behalf-of through Entra](labs/06-entra-on-behalf-of.md) | Downstream calls carry an Entra-issued delegated token; no standing access | 04, 05 (step 1) |
| [07 · Identity: delegation, agent identity, and your current service](labs/07-identity-delegation.md) | What Enterprise replaces in a custom identity service, and what remains | 04 to 06 (read) |
| [08 · kagent agents use the gateway for models and tools](labs/08-kagent-through-the-gateway.md) | No model or tool access that bypasses the gateway; per-user model access | 04, 05 |
| [09 · Bring your own agent (Deep Agents)](labs/09-bring-your-own-agent.md) | A BYO agent on Substrate; wake time measured | 08 |
| [10 · One front door: A2A through the gateway](labs/10-a2a-front-door.md) | A web front end reaches agents through the gateway, runtime-independent | 08, 09 |
| [11 · Observability: Datadog, Prometheus, LangSmith, Splunk](labs/11-observability.md) | Telemetry lands where you already look | 04, 08 |
| [12 · Cost attribution and budgets](labs/12-cost-and-budgets.md) | Spend by team and user; budgets enforced | 04, 08 (11 optional) |
| [13 · MCP Code Mode](labs/13-code-mode.md) | Fewer round trips and less context, measured | 04, 05, 08 |
| [14 · Coding agents and GitHub](labs/14-coding-agents-github.md) | Claude Code and Codex through the gateway; GitHub tools per user | 04, 05, 08 |

**Order:**

- 00 first. 01 and 02 both need 00 and are independent of each other. 03 and 04 need 01 and 02.
- 05 to 07 build on 04. 06 reuses the namespace and helpers from 05.
- 08 needs 04 and 05; 09 needs 08; 10 needs 08 and 09.
- 11 to 14 each need 04 and 08; 13 and 14 also need 05. 14 is a stretch part.

## Before you start

- Trial licenses: one for agentgateway Enterprise, one for kagent Enterprise. Agent Substrate also needs the agentgateway license.
- Cluster: Kubernetes 1.34 or newer, a default StorageClass, room for about 8 vCPU and 16 GiB beyond what runs today.
- Entra: a test tenant, and an Entra administrator who can set up the app registrations, groups and admin consent that parts 04 to 06 list under **What your Entra tenant needs**.
- Tools: `kubectl`, `helm` 3.14+, `jq`, `yq` (v4), `envsubst`, the `kagent` CLI `2026.11.2`, and Argo CD if you use it.
