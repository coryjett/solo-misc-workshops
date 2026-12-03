# solo-misc-workshops

Demos, workshops and reference material for Solo.io's agentic platform: Solo Enterprise for agentgateway, Solo Enterprise for kagent, and agentregistry.

**Start here:** the [agentic platform lab](workshops/agentic-platform-demo/). Every demo is a short chain of its modules.

## Agentic platform lab

One local Kubernetes lab (agentgateway Enterprise, Solo Enterprise for kagent on Agent Substrate, agentregistry, Keycloak) and bite-size, industry-neutral modules: MCP, A2A, LLM routing and guardrails, identity and token exchange, agents, cost, observability, the registry. Each module is a few minutes; chain them for any audience.

- **[Modules and suggested chains](workshops/agentic-platform-demo/modules/README.md)**
- **[Deck and presenter runbook](https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/decks/index.html)** (one link per chain: `#<topics>/<chain>`)
- **[Environment diagram](https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/environment-diagram.html)**
- **[Lab setup](workshops/agentic-platform-demo/README.md)**

Versions are pinned in `workshops/agentic-platform-demo/env.sh`. CI rebuilds the lab and runs every module nightly, and tests newer releases weekly.

## POC guide

- **[Open source to Enterprise, four-week POC](workshops/poc-oss-to-enterprise/)**: for a team that runs open source agentgateway and kagent and wants to run the POC itself: migration, Entra ID sign-in and on-behalf-of, MCP through the gateway, agents on Substrate, A2A, observability, cost, Code Mode.

## Other deployment modes

- **[Standalone agentgateway](workshops/agw-standalone-demo/)**: the gateway as a binary, no Kubernetes (VMs, edge).

## Reference material (to send, not to demo)

- **[Requirements Q&A](agentgateway-requirements-qa/)** ([web page](https://coryjett.github.io/solo-misc-workshops/agentgateway-requirements-qa/)): row-by-row answers to common enterprise AI gateway requirements.
- **[Authentication patterns](Agentgateway-AuthN-Patterns/)** ([interactive picker](https://coryjett.github.io/solo-misc-workshops/Agentgateway-AuthN-Patterns/)): which authentication pattern fits, whether two patterns combine, and the module that shows each one.
- **[On-behalf-of token exchange, explained](workshops/obo-token-exchange-enablement/)**: teaching guide for token exchange and delegation.
- **[Deployment models for shared clusters](Agentgateway-Deployment-Models/)**: where the gateway runs when a platform team owns clusters and app teams own namespaces.

## Building a demo

- Copy the [walkthrough template](workshops/agentic-platform-demo/modules/WALKTHROUGH-TEMPLATE.md) and keep it with your customer notes, outside this repo.
- New capability goes in as a generic module, not a customer-specific demo.
- No customer, prospect or person names anywhere in this repo. CI checks for them.

## Repo conventions

- **CI:** content checks on every push (card format, links, style, names, generated pages current); nightly full lab test; weekly upgrade check against new releases.
- **GitHub Pages** publishes the lab, its deck and diagram, and the requirements Q&A. `_config.yml` lists what is excluded.
- **Secrets** live in gitignored files (`local.env`, `.env`) and GitHub Actions secrets, never in the repo.
