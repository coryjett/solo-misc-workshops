# <Customer> · <title> · <date> · <time> ET

**Links**
- Meeting: <link>
- Deck (intro and demo in one): https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/decks/index.html#<topics>/<chain> (arrows, N for notes, T for topics)
- Runbook (your screen only): https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/decks/runbook.html#<topics>/<chain> (same hash; follows the deck; R in the deck opens it)
- Architecture diagram: https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/environment-diagram.html#tour-<chain> (Walkthrough view follows the chain; arrow keys)
- Solo UI (agentgateway): http://localhost:8082 · kagent UI: http://localhost:8084 (Keycloak sign-in: admin window normal, eng-dev window Incognito)
- MCP Inspector (G1, G3, G-modules with UI steps): http://127.0.0.1:6274, started in the module with `./scripts/inspector.sh eng-dev http://localhost:8081/mcp`
- Registry UI (only if an R module is in the chain): http://localhost:12121/are/
- Siesta account: <link> (<stage, open opportunity, AE>)

**Who**
- <name>: <one line>

**Context** (<source, date>)
- <environment: Kubernetes flavour, cloud vs on-prem, IdP, model providers, existing gateways>
- <goal in their words>

**Their asks, mapped**
| Ask | Show | Module |
|---|---|---|
| <their ask> | <what they will see> | <ID> |
| <ask that is a likely question> | <what it shows> | <ID> (backup) |

**Plan (about <n> min)**
- Intro, what they want from today: 5 min
- Slides: <topics>: <n> min
- Demo: about <n> min (chain below)
- <roadmap topic>, next steps: <n> min

**Chain:** S0 > <IDs> · about <n> min

| # | Module | Min | For <Customer> |
|---|---|---|---|
| 0 | [S0](https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/modules/S0-preflight.html) | - | Before the call |
| 1 | [<ID>](https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/modules/<ID>-<slug>.html) | <n> | <3-6 words tied to their ask> |

**Say**
- <one claim per bullet, true of the running lab>
- If asked about <likely question>: [<backup ID>](<pages URL>) <step> (about <n> min). Then `./modules/run-module.sh <ID> --cleanup`.

**<Roadmap topic> (what we can say)**
- Today: <shipped, checked against source or release notes>
- Roadmap: <direction, no date>

**Internal (do not say)**
- <packaging or roadmap facts the customer must not hear; open issues by number>

**Don't claim**
- <limits; copy from the module cards>
- <anything not shown live, and anything only in an unreleased build>

**Gaps to cover**
- **<ask with no module>:** <what to say instead, or the nearest module>

**Ask**
- <discovery questions>

**Owed from last call**
- <item>

**Before the call**
- <owed prep: confirm time and attendees, opportunity in Salesforce, a rehearsal run>

## Day of

**T-15**
```bash
cd ~/Documents/Workspace/Solo/solo-misc-workshops/workshops/agentic-platform-demo
./verify.sh && ./verify-gateway.sh && ./reset.sh
. ./env.sh; clear
```
Then open the Solo UI (http://localhost:8082) and the kagent UI (http://localhost:8084) as admin, and an Incognito kagent window as eng-dev; check the kagent chat list is empty (reset.sh does not clear chats: Select all, then Delete all selected).

**Terminal 2**
```bash
kubectl --context kind-agentic-demo -n agentgateway-system logs deploy/mcp-gateway -f \
  | grep --line-buffered -E 'protocol=(a2a|mcp|llm)'
```

**Live**
- The runbook has every step: Go to, Run, Type, See.
- Undo a module with `./modules/run-module.sh <ID> --cleanup`. Never `./reset.sh` during the call.
- <module-specific fallbacks, for example "the self-hosted model can 524: start a New chat">

**Expected refusals**
- No token: `HTTP 401`
- Hidden tool: `unknown resource`
- Guard: `HTTP 403`
