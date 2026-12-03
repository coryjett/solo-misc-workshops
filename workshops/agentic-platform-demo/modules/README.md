# Agentic platform demo: modules

Bite-size, industry-neutral modules on one lab (agentregistry Enterprise, agentgateway Enterprise, kagent, Keycloak as the IdP). Pick the modules that match the audience and chain them. Every command in a module was tested on this lab.

## Contents

<!-- toc:start -->
- [Modules](#modules)
  - [Setup](#setup)
  - [Platform](#platform)
  - [MCP](#mcp)
  - [Identity](#identity)
  - [A2A](#a2a)
  - [Agents](#agents)
  - [LLM](#llm)
  - [Registry](#registry)
  - [Ecosystem](#ecosystem)
- [Rehearse or step through a module](#rehearse-or-step-through-a-module)
- [Chaining rules](#chaining-rules)
- [Suggested chains](#suggested-chains)
- [Recovery](#recovery)
- [Gateway labs from the enterprise agentgateway workshop](#gateway-labs-from-the-enterprise-agentgateway-workshop)
- [Related modules elsewhere in this repo](#related-modules-elsewhere-in-this-repo)
- [Building a customer walkthrough](#building-a-customer-walkthrough)
- [Lab setup](#lab-setup)
<!-- toc:end -->

**Personas** (password = username): `admin` platform team · `approver` approves registry changes · `eng-dev` engineering developer · `sales-dev` sales developer (also stands in for a partner or restricted user) · `auditor` read-only.

## Modules

| ID | Area | Module | Min |
|---|---|---|---|
| [S0](S0-preflight.md) | Setup | Pre-flight (do before every demo) | - |
| [P1](P1-platform-on-kubernetes.md) | Platform | What it looks like on Kubernetes (containers, control plane, data plane) | 5 |
| [P2](P2-observability.md) | Platform | Observability: one view of MCP, A2A and LLM traffic | 5 |
| [P3](P3-load-and-failure.md) | Platform | Under load: latency the gateway adds, and behaviour when a backend fails | 5 |
| [G1](G1-mcp-per-team-tools.md) | MCP | One MCP endpoint for many systems, including a REST API as tools | 3 |
| [G2](G2-mcp-down-scoped-saas.md) | MCP | Down-scoped SaaS tools (mail and code-hosting stand-ins) | 8 |
| [G3](G3-mcp-guardrails.md) | MCP | Guardrails on tool calls: block destructive tools, mask PII | 4 |
| [G4](G4-token-flow-obo.md) | Identity | Token flow: on-behalf-of, the backend never sees the user's token | 4 |
| [G5](G5-mcp-tool-search.md) | MCP | Tool search: hundreds of tools without filling the context | 5 |
| [G6](G6-mcp-guardrail-service.md) | MCP | Your guardrail service: a third-party check on every tool call | 6 |
| [G7](G7-mcp-tool-rate-limits.md) | MCP | Rate-limit one tool, not the endpoint | 4 |
| [A1](A1-a2a-who-calls-whom.md) | A2A | A2A: who can call whom | 8 |
| [A2](A2-a2a-kill-switch.md) | A2A | Stop an agent now: a kill switch at the gateway | 4 |
| [K1](K1-kagent-agents-on-the-platform.md) | Agents | Agents on the platform: kagent behind the gateway | 5 |
| [K2](K2-kagent-same-agent-different-user.md) | Agents | Same agent, different user, different tools | 4 |
| [K3](K3-kagent-gateway-policy-follows-the-agent.md) | Agents | Gateway policy follows the agent: PII masking and prompt guard | 4 |
| [K4](K4-kagent-approval-before-change.md) | Agents | A person approves before the agent changes anything | 4 |
| [K5](K5-kagent-who-may-build-and-use.md) | Agents | Who may build agents, who may only use them | 4 |
| [K6](K6-kagent-sandbox-and-egress.md) | Agents | Sandboxed agents: no outbound access until a policy allows it | 5 |
| [K7](K7-kagent-build-an-agent.md) | Agents | Build an agent in the UI | 5 |
| [K8](K8-kagent-tracing.md) | Agents | Follow an agent's work: tracing and analytics | 3 |
| [K9](K9-kagent-fleet-view.md) | Agents | The agent fleet: dashboard and Substrate | 3 |
| [L1](L1-llm-routing-failover.md) | LLM | LLM routing and failover (virtual models) | 5 |
| [L2](L2-llm-access-by-identity.md) | LLM | Model access by identity | 3 |
| [L3](L3-llm-prompt-guard.md) | LLM | Prompt-injection guard and prompt masking | 3 |
| [L4](L4-llm-token-budgets.md) | LLM | Token budgets per user | 4 |
| [L5](L5-llm-cost-and-budgets.md) | LLM | What it costs: rate card, dollar budgets, usage export | 5 |
| [L7](L7-llm-api-keys.md) | LLM | Tell callers apart behind a key: API keys and virtual keys | 4 |
| [X1](X1-extension-points.md) | Platform | Extension points: plug your own logic into routing and policy | 5 |
| [X2](X2-ext-authz-policy-engine.md) | Platform | Your policy engine decides: OPA over ext_authz | 6 |
| [R0](R0-registry-open-source-workflow.md) | Registry | agentregistry open source: build, publish, discover | 6 |
| [R1](R1-registry-catalog.md) | Registry | What exists: the catalog | 5 |
| [R2](R2-registry-team-scoping.md) | Registry | Who sees what in the catalog | 3 |
| [R3](R3-registry-approval.md) | Registry | A change request and its approval | 6 |
| [R4](R4-registry-publish-to-gateway.md) | Registry | Publish an MCP server to the gateway, self-service | 6 |
| [R6](R6-audit-trail.md) | Registry | The audit trail | 4 |
| [D1](D1-agentdesktop.md) | Ecosystem | agentdesktop: the AI tools on the developer's laptop, governed (draft) | 8 |
| [D2](D2-agentshield.md) | Ecosystem | agentshield: who can reach what, beside the gateway (draft) | 6 |
| [D3](D3-agentevals.md) | Ecosystem | agentevals: score agents from their OpenTelemetry traces (draft) | 5 |

<!-- areas:start -->
### Setup
- [S0 · Pre-flight (do before every demo)](S0-preflight.md)

### Platform
- [P1 · What it looks like on Kubernetes (containers, control plane, data plane)](P1-platform-on-kubernetes.md) _(5 min)_
- [P2 · Observability: one view of MCP, A2A and LLM traffic](P2-observability.md) _(5 min)_
- [P3 · Under load: latency the gateway adds, and behaviour when a backend fails](P3-load-and-failure.md) _(5 min)_
- [X1 · Extension points: plug your own logic into routing and policy](X1-extension-points.md) _(5 min)_
- [X2 · Your policy engine decides: OPA over ext_authz](X2-ext-authz-policy-engine.md) _(6 min)_

### MCP
- [G1 · One MCP endpoint for many systems, including a REST API as tools](G1-mcp-per-team-tools.md) _(3 min)_
- [G2 · Down-scoped SaaS tools (mail and code-hosting stand-ins)](G2-mcp-down-scoped-saas.md) _(8 min)_
- [G3 · Guardrails on tool calls: block destructive tools, mask PII](G3-mcp-guardrails.md) _(4 min)_
- [G5 · Tool search: hundreds of tools without filling the context](G5-mcp-tool-search.md) _(5 min)_
- [G6 · Your guardrail service: a third-party check on every tool call](G6-mcp-guardrail-service.md) _(6 min)_
- [G7 · Rate-limit one tool, not the endpoint](G7-mcp-tool-rate-limits.md) _(4 min)_

### Identity
- [G4 · Token flow: on-behalf-of, the backend never sees the user's token](G4-token-flow-obo.md) _(4 min)_

### A2A
- [A1 · A2A: who can call whom](A1-a2a-who-calls-whom.md) _(8 min)_
- [A2 · Stop an agent now: a kill switch at the gateway](A2-a2a-kill-switch.md) _(4 min)_

### Agents
- [K1 · Agents on the platform: kagent behind the gateway](K1-kagent-agents-on-the-platform.md) _(5 min)_
- [K2 · Same agent, different user, different tools](K2-kagent-same-agent-different-user.md) _(4 min)_
- [K3 · Gateway policy follows the agent: PII masking and prompt guard](K3-kagent-gateway-policy-follows-the-agent.md) _(4 min)_
- [K4 · A person approves before the agent changes anything](K4-kagent-approval-before-change.md) _(4 min)_
- [K5 · Who may build agents, who may only use them](K5-kagent-who-may-build-and-use.md) _(4 min)_
- [K6 · Sandboxed agents: no outbound access until a policy allows it](K6-kagent-sandbox-and-egress.md) _(5 min)_
- [K7 · Build an agent in the UI](K7-kagent-build-an-agent.md) _(5 min)_
- [K8 · Follow an agent's work: tracing and analytics](K8-kagent-tracing.md) _(3 min)_
- [K9 · The agent fleet: dashboard and Substrate](K9-kagent-fleet-view.md) _(3 min)_

### LLM
- [L1 · LLM routing and failover (virtual models)](L1-llm-routing-failover.md) _(5 min)_
- [L2 · Model access by identity](L2-llm-access-by-identity.md) _(3 min)_
- [L3 · Prompt-injection guard and prompt masking](L3-llm-prompt-guard.md) _(3 min)_
- [L4 · Token budgets per user](L4-llm-token-budgets.md) _(4 min)_
- [L5 · What it costs: rate card, dollar budgets, usage export](L5-llm-cost-and-budgets.md) _(5 min)_
- [L7 · Tell callers apart behind a key: API keys and virtual keys](L7-llm-api-keys.md) _(4 min)_

### Registry
- [R0 · agentregistry open source: build, publish, discover](R0-registry-open-source-workflow.md) _(6 min)_
- [R1 · What exists: the catalog](R1-registry-catalog.md) _(5 min)_
- [R2 · Who sees what in the catalog](R2-registry-team-scoping.md) _(3 min)_
- [R3 · A change request and its approval](R3-registry-approval.md) _(6 min)_
- [R4 · Publish an MCP server to the gateway, self-service](R4-registry-publish-to-gateway.md) _(6 min)_
- [R6 · The audit trail](R6-audit-trail.md) _(4 min)_

### Ecosystem
- [D1 · agentdesktop: the AI tools on the developer's laptop, governed (draft)](D1-agentdesktop.md) _(8 min)_
- [D2 · agentshield: who can reach what, beside the gateway (draft)](D2-agentshield.md) _(6 min)_
- [D3 · agentevals: score agents from their OpenTelemetry traces (draft)](D3-agentevals.md) _(5 min)_
<!-- areas:end -->

## Rehearse or step through a module

```bash
./modules/run-module.sh G2            # runs the module's commands, shows output
./modules/run-module.sh A1 --step     # one command at a time (Enter to continue), useful live
./modules/run-module.sh R4 --cleanup  # undo one module's changes (R3, R4)
./modules/run-module.sh --all         # rehearsal: every module with commands; non-zero exit = something broke
```
Lines whose comment says "refused", "403" or "blocked" are expected refusals.

## Chaining rules

1. Start with **S0** (pre-flight). After that, modules can run in any order: each one sets up what it needs.
2. **A1, A2, R3, R4, K6 and K7 change state** (allow a call, stop an agent, approve, publish, allow egress, build an agent). Each card's **Cleanup** undoes just that module and is safe mid-demo (`./modules/run-module.sh <ID> --cleanup`). `./reset.sh` (about 40 seconds) undoes everything but also clears every user's chats: run it before or after the call, never between modules. All other modules leave no state behind.
3. Keep a demo to about 40 minutes of modules; leave the rest for questions.
4. Show refusals in Terminal 2 (the live log), not in the UI.
5. Do it in the CLI, then show the same fact in the UI (each module ends with a **Same thing in the UI** beat).

## Suggested chains

| Audience | Chain | Min |
|---|---|---|
| [First look, gateway (any industry)](tracks/first-look-gateway-any-industry.md) | [S0](S0-preflight.md) > [P1](P1-platform-on-kubernetes.md) > [G1](G1-mcp-per-team-tools.md) > [G2](G2-mcp-down-scoped-saas.md) > [A1](A1-a2a-who-calls-whom.md) > [L1](L1-llm-routing-failover.md) > [P2](P2-observability.md) | 40 |
| [Security-led](tracks/security-led.md) | [S0](S0-preflight.md) > [G1](G1-mcp-per-team-tools.md) > [G3](G3-mcp-guardrails.md) > [G4](G4-token-flow-obo.md) > [A1](A1-a2a-who-calls-whom.md) > [L2](L2-llm-access-by-identity.md) > [L3](L3-llm-prompt-guard.md) > [P2](P2-observability.md) | 37 |
| [Platform / Kubernetes team](tracks/platform-kubernetes-team.md) | [S0](S0-preflight.md) > [P1](P1-platform-on-kubernetes.md) > [G1](G1-mcp-per-team-tools.md) > [G2](G2-mcp-down-scoped-saas.md) > [X1](X1-extension-points.md) > [P2](P2-observability.md) | 32 |
| [AI/agent developers](tracks/ai-agent-developers.md) | [S0](S0-preflight.md) > [G2](G2-mcp-down-scoped-saas.md) > [A1](A1-a2a-who-calls-whom.md) > [L1](L1-llm-routing-failover.md) > [L2](L2-llm-access-by-identity.md) > [X1](X1-extension-points.md) > [P2](P2-observability.md) | 37 |
| [Governance and catalog (registry)](tracks/governance-and-catalog-registry.md) | [S0](S0-preflight.md) > [R1](R1-registry-catalog.md) > [R2](R2-registry-team-scoping.md) > [R3](R3-registry-approval.md) > [R4](R4-registry-publish-to-gateway.md) > [R6](R6-audit-trail.md) | 24 |
| [Full platform (gateway + registry)](tracks/full-platform-gateway-registry.md) | [S0](S0-preflight.md) > [R1](R1-registry-catalog.md) > [R3](R3-registry-approval.md) > [R4](R4-registry-publish-to-gateway.md) > [G2](G2-mcp-down-scoped-saas.md) > [A1](A1-a2a-who-calls-whom.md) > [P2](P2-observability.md) > [R6](R6-audit-trail.md) | 41 |
| [Agents on the platform (kagent)](tracks/agents-on-the-platform-kagent.md) | [S0](S0-preflight.md) > [K1](K1-kagent-agents-on-the-platform.md) > [K7](K7-kagent-build-an-agent.md) > [K2](K2-kagent-same-agent-different-user.md) > [K3](K3-kagent-gateway-policy-follows-the-agent.md) > [K4](K4-kagent-approval-before-change.md) > [K5](K5-kagent-who-may-build-and-use.md) > [K6](K6-kagent-sandbox-and-egress.md) > [K8](K8-kagent-tracing.md) > [K9](K9-kagent-fleet-view.md) | 38 |
| [Multi-team agent platform (kagent)](tracks/multi-team-agent-platform-kagent.md) | [S0](S0-preflight.md) > [K1](K1-kagent-agents-on-the-platform.md) > [K6](K6-kagent-sandbox-and-egress.md) > [K5](K5-kagent-who-may-build-and-use.md) > [K2](K2-kagent-same-agent-different-user.md) > [A1](A1-a2a-who-calls-whom.md) > [K7](K7-kagent-build-an-agent.md) > [K4](K4-kagent-approval-before-change.md) > [K9](K9-kagent-fleet-view.md) | 38 |
| [20-minute executive](tracks/20-minute-executive.md) | [S0](S0-preflight.md) > [G2](G2-mcp-down-scoped-saas.md) > [A1](A1-a2a-who-calls-whom.md) > [P2](P2-observability.md) | 21 |

## Recovery

| Symptom | Fix |
|---|---|
| 401 everywhere | Keycloak restarted: `./scripts/01-keycloak.sh`, retry |
| Agent call hangs | `kubectl --context kind-agentic-demo -n demo-tools rollout restart deploy agent-a agent-b agent-c` |
| Wrong tool counts | `./scripts/04-gateway-config.sh` |
| Node NotReady after a Docker restart | `./down.sh && ./up.sh` (about 15 min), then S0 |

## Gateway labs from the enterprise agentgateway workshop

For a deeper gateway dive than these modules, use the labs in the [enterprise agentgateway workshop](https://github.com/solo-io/fe-enterprise-agentgateway-workshop) as they are. They run on that workshop's own install (its labs `001` and `002`), not on this lab, and the links follow its `main`, so new labs show up as they land. When one becomes a regular part of demos, write a short module for it here on `mcp-gateway`, using the lab as the reference.

| When the conversation goes to | Workshop section |
|---|---|
| LLM routing, failover, providers | [Routing](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#routing), [Inference](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#inference) |
| MCP: federation, OpenAPI to MCP, tool modes, OAuth | [MCP](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#mcp-model-context-protocol) |
| Auth, OPA, WAF, TLS, virtual keys | [Security](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#security) |
| Rate limits (request and token) | [Rate Limiting](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#rate-limiting) |
| Guardrails and transformations | [Guardrails](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#guardrails), [Transformations](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#transformations) |
| On-behalf-of and delegation | [Identity & Delegation](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#identity--delegation) |
| Agent frameworks and coding agents | [Agent Frameworks](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#agent-frameworks), [Agent Harnesses](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#agent-harnesses) |
| Evaluations, load testing, observability | [Evaluations](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#evaluations), [Load Testing](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#load-testing), [Observability](https://github.com/solo-io/fe-enterprise-agentgateway-workshop#observability) |
| Curated sequences | [LLM track](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/blob/main/tracks/llm-track.md), [MCP track](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/blob/main/tracks/mcp-track.md) |

## Related modules elsewhere in this repo

These agentic workshops run on their own environments. Reach for one when the audience needs a different deployment mode or a deeper dive than the lab gives.

### Demos and deep dives

| Module | Use when | Needs | Where |
| :--- | :--- | :--- | :--- |
| Standalone gateway (VM / binary) | no Kubernetes, VMs or edge | agentgateway binary, no cluster | [workshops/agw-standalone-demo](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/agw-standalone-demo) |
| Three-product tour (registry, gateway, kagent, shared SSO) | a guided 50 minute build-up story instead of modules | own kind cluster, OpenAI key | [workshops/enterprise-demo](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/enterprise-demo) |
| kagent security | agent runtime RBAC, access policies, kagent UI | own cluster, Keycloak | [workshops/kagent-security](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/kagent-security) |
| End-to-end agent identity and delegation | identity teams want every hop secured, registry plus gateway | own kind cluster, Keycloak | [e2e-agent-identity-delegation](https://github.com/coryjett/solo-misc-workshops/tree/main/e2e-agent-identity-delegation), [workshops/agent-identity-token-exchange](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/agent-identity-token-exchange) |
| On-behalf-of token exchange | OBO with the built-in STS, or an external STS with opaque tokens | any cluster, Keycloak | [workshops/obo-token-exchange](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/obo-token-exchange), [flow13-token-exchange](https://github.com/coryjett/solo-misc-workshops/tree/main/flow13-token-exchange) |
| Okta token exchange | the IdP is Okta and a downstream (data platform) needs its own audience and scope | Okta tenant | [workshops/okta-token-exchange](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/okta-token-exchange) |
| Two credentials on one MCP route | user JWT plus a separate service credential (Snowflake example) | Snowflake account, IdP | [workshops/Snowflake-Token-Exchange-Workshop](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/Snowflake-Token-Exchange-Workshop) |
| External authorization with Cedar | policy-as-code teams, bring-your-own ext_authz | own cluster | [workshops/cedar-extauthz](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/cedar-extauthz) |
| Coding assistants through the gateway | developers' Claude Code LLM calls go through the gateway with per-user OIDC tokens | Okta (or other OIDC), Claude Code | [workshops/claude-code-llm-via-agw-oidc](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/claude-code-llm-via-agw-oidc) |
| Basic OIDC / JWT | first look at JWT auth on a route with Keycloak | any cluster | [workshops/oidc-integration](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/oidc-integration) |

### Reference material (to send, not to demo)

| Module | Use when | Where |
| :--- | :--- | :--- |
| Authentication patterns, with a decision flowchart | "which auth pattern fits us?" | [Agentgateway-AuthN-Patterns](https://github.com/coryjett/solo-misc-workshops/tree/main/Agentgateway-AuthN-Patterns) |
| Deployment models for shared clusters | platform team owns clusters, app teams own namespaces, multi-cluster | [Agentgateway-Deployment-Models](https://github.com/coryjett/solo-misc-workshops/tree/main/Agentgateway-Deployment-Models) |
| Requirements Q&A | answering an RFP or requirements list | [agentgateway-requirements-qa](https://github.com/coryjett/solo-misc-workshops/tree/main/agentgateway-requirements-qa) |
| OBO enablement guide | teaching token exchange from zero | [workshops/obo-token-exchange-enablement](https://github.com/coryjett/solo-misc-workshops/tree/main/workshops/obo-token-exchange-enablement) |

## Building a customer walkthrough

A demo is a walkthrough doc: the chain of modules plus one line of framing per module in the customer's words. Copy [WALKTHROUGH-TEMPLATE.md](WALKTHROUGH-TEMPLATE.md), keep it with the customer's notes, and never commit it here (no customer names in this repo).

Present from the shared deck, not a customer copy: `https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/decks/index.html#<topics>/<chain>` (see the [main README](../README.md)). Every track page links its own deck. Keep `decks/runbook.html#<topics>/<chain>` (same link) on your own screen: each module's steps, expected results, what to say and cleanup, following the deck's slide.

**After editing a card, the module list or the diagram**, run `python3 modules/build-nav.py modules` from `workshops/agentic-platform-demo`. It rebuilds the navigation, the track pages and the deck's module slides (each slide's bullets come from the card's `## Framing`). Commit and push; GitHub Pages serves the result.

## Lab setup

Copy `local.env.example` to `local.env` (gitignored) and fill in the license path and model endpoints, then `./up.sh` (about 15 minutes). `./down.sh` removes the cluster.
