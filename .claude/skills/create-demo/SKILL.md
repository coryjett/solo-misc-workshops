---
name: create-demo
description: >
  Prepare a customer demo the standard way: account prep, a chain of existing
  modules, a scannable walkthrough, one shared deck link (intro and demo),
  then a verified end-to-end run. TRIGGER when asked to prep for a customer
  call or demo, build a demo for an account, write a walkthrough, or "what's
  the agenda for <customer>". Reuses the generic modules in
  workshops/agentic-platform-demo; never builds customer-specific code.
---

# Create a customer demo

A customer demo is a **walkthrough that chains generic modules**, not a new build. New capability goes into the repo as a generic module first; the customer only gets a one-page walkthrough.

**Inputs:** customer name, call date and time. Ask only if the calendar and CRM cannot answer.
**Outputs (outside this repo):** `$CUSTOMERS_DIR/<Customer>/call-prep-<date>.md` and `walkthrough-<date>.md`. Customer `architecture.html` or `deck.html` only for demos outside the modules. `CUSTOMERS_DIR` defaults to `~/Documents/Workspace/Customers`.
**Outputs (inside this repo):** only generic modules, fixes and rehearsal checks. Never a customer, prospect or person name.

## 1. Account prep

Gather, then write `templates/call-prep.md` filled in:

- **Meeting:** the CRM's upcoming meetings (time, attendees, meeting link, AI summary).
- **History:** recent call briefs and emails for the account. Read the briefs, not just previews.
- **Their words:** what they asked to see, quoted where possible. This drives the chain.
- **Environment:** Kubernetes flavour, cloud vs on-prem, IdP, model providers, existing gateways.
- **Owed:** promises from the last call, by owner.

If a source is unreachable (mail or calendar scope), say which and carry on with the rest. Do not guess what an unread email says.

## 2. Pick the chain

- Open `workshops/agentic-platform-demo/modules/README.md`. Map each ask to a module: G (MCP), L (LLM), A (A2A), K (kagent behind the gateway), P/X (platform, extension), R (registry).
- kagent-first conversation: chain the K modules (K1 overview, K7 build, K2-K6 identity, guardrails, approval, roles, sandbox, K8 tracing, K9 fleet, K10 evaluations).
- Aim for about 40 minutes plus questions. Start with S0. End with P2 (observability) when the gateway is in play.
- **Gap?** Build a generic module card (Framing, Proves, Needs, Steps, Say, Don't claim, Cleanup), add it to the module README table and the diagram's `M` table, add a rehearsal check, run it, commit. Then reference it. Never put customer logic in the repo.

## 3. Walkthrough

Copy `templates/walkthrough.md` to `$CUSTOMERS_DIR/<Customer>/walkthrough-<date>.md` and fill it in.

Rules (the reader is presenting live):
- Header line, then bold labels. One fact per bullet. Short table cells.
- No em dashes, no arrows in prose. No "Claude-isms".
- Link each module to its rendered page: `https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/modules/<ID>-<slug>.html`.
- Keep every section of the template, filled or marked "none": Links, Who, Context, Their asks mapped (with likely questions as backup rows), Plan, Chain, Say, roadmap (what we can say), Internal (do not say), Don't claim, Gaps to cover, Ask, Owed, Before the call, Day of.
- **Links always include:** the deck and runbook (same `#<topics>/<chain>` hash), the architecture diagram (`environment-diagram.html#tour-<chain>`), the Solo UI (http://localhost:8082) and kagent UI (http://localhost:8084) with which window signs in as whom, the MCP Inspector (http://127.0.0.1:6274) when a G module has UI steps, the registry UI only when an R module is in the chain, and the Siesta account. When the chain changes, update every hash (deck, runbook, diagram).
- **Likely questions get a tested backup:** map each environment fact they gave (for example two IdPs) to the nearest module step, run it once, and add it as a backup row, a "Say: if asked..." line with its cleanup, and its limit under Don't claim.
- **Product status is checked, not remembered:** what is shipped vs only in an unreleased build vs direction comes from source, release notes or Slack, and anything not sold on its own stays out of the chain and under Internal.
- Every "Say" line must be true of the running lab. Anything not shown live goes under **Don't claim**.

## 4. Demo pages

Prefer the shared deck and diagram, tailored by their links. Only a demo outside the modules gets customer-folder pages, linked by local path.

- **Module-lab demo** (`agentic-platform-demo`): run it off the shared repo, no customer copies. One link drives the whole call, intro slides and demo together:
  - **Deck:** `https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/decks/index.html#<topics>/<chain>`, for example `#kagent+substrate+demo/K1-K6-K5-K2-A1-K7-K4-K9`.
  - It shows the intro slides for the topics, an agenda slide for the chain, then one slide per module: framing, what they will see, "Open the card", and the lab diagram with that module lit. Walk the slides as you demo.
  - **Runbook:** `.../decks/runbook.html#<topics>/<chain>`, same hash as the deck. Everything needed to talk, so the presenter never reads the shared deck: each intro slide's talk track (its `<aside>` notes) and what is on it; each module's Set the stage (Framing), They will see, then the steps. Presenter only: each module's Steps, Expect, Say, Don't claim and Cleanup from the cards, copy buttons, a clock against planned minutes. Open in a second window of the same browser (or R in the deck); it follows the deck's slide, and "Show this module on the deck" moves the deck. Generated by `build-deck.py`, so it never needs editing.
  - **Demo (optional):** `https://coryjett.github.io/solo-misc-workshops/workshops/agentic-platform-demo/environment-diagram.html#tour-<chain>`, the diagram alone, for a second screen or a diagram-only call.
  - A chain worth reusing goes into the module README's suggested chains, with no customer name.
  - A new or renamed module goes into `environment-diagram.html` (`M` table) and is republished to the shared artifact's same URL.
  - After any card or diagram change, run `python3 modules/build-nav.py modules` (from `workshops/agentic-platform-demo`). It also runs `decks/build-deck.py`, which rebuilds the deck's module slides from the README, each card's `## Framing` and the diagram. Commit and push the deck with the cards; Pages serves the push.
- **Any other demo** (a lab outside the modules): build `$CUSTOMERS_DIR/<Customer>/architecture.html` with the same engine as the lab diagram:
  - Copy the `<style>` block and the `<script>` from `environment-diagram.html`.
  - Draw a new inline SVG: one `data-k` key per box, chip and edge; label every arrow.
  - Replace the `M` table with one entry per beat (`t` title, `a` beat, `k` keys to light, `p` what it proves, `s` what they will see), and the parent-box rules in `light()` with this diagram's prefixes.
  - Environment view describes the components; Walkthrough view steps through the beats with arrow keys.
- **Deck:** use the shared deck, `workshops/agentic-platform-demo/decks/index.html`, tailored by the link instead of a customer copy: `#<topics joined by +>/<chain>`. Topics: `vision` (aliases `pitch`, `strategy`), `overview` (aliases `why`, `intro`), `agentgateway` (alias `agw`), `kagent`, `substrate`, `registry`, `demo` (alias `lab`). `vision` is Solo's standard pitch (image slides from the Solo agentic vision deck, see `decks/vision/README.md`) and `overview` is the problem and what good looks like; both are optional and show only when the link names them, in that order after the cover (`#vision+overview+kagent+demo/K1-K4`). A link with only a chain (`#K1-K4`) derives the topics, adding `overview` but not `vision`; no link at all shows every topic except `vision`. T opens the topic picker, N toggles notes. New generic intro slides go into the shared deck with a `data-topics` tag; module slides are generated, never hand-edited (they live between the `build:modules` markers). Only build `$CUSTOMERS_DIR/<Customer>/deck.html` (from `templates/deck.html`) for slides that are truly customer-specific.
- **Check every page in a headless browser** before linking it: no script errors, nothing rendered outside the slide stage, no visible `<aside>` notes, each view screenshotted. Wait for transitions (0.2 s) before a screenshot, or lit elements look dim.

## 5. Verify end to end

Do not hand over a walkthrough that has not run.

- **Lab:** `./verify.sh && ./verify-gateway.sh && ./reset.sh` in `agentic-platform-demo`. Run `./reset.sh` again after a rehearsal so the lab is clean for the call.
- **Command-line modules:** `./modules/run-module.sh <ID>` for each module in the chain. Check the output against the card's Expect lines, not just exit codes.
- **UI modules:** `modules/rehearse/kagent.mjs` (K1-K10; `node kagent.mjs K10` runs only K10). Never run `S0` or `reset.sh` while a rehearsal is running: reset deletes the agents under test.
- **Two browser windows:** S0 opens an **admin window** (normal) and an **eng-dev window** (incognito); all incognito windows share one sign-in, so that is the limit. Every kagent Go to names its window; other users (sales-dev, auditor) borrow the eng-dev window (sign out, sign in, switch back) or use a terminal option.
- **Framing sets the stage:** every card has `## Framing`, about three bullets: the problem, why it matters, then `Next:` what you are about to show. It is the module's deck slide and the runbook's **Set the stage** box at the top of the module, said before step 1.
- **Step bullets are verbs:** `- **Go to:**` opens every step that starts somewhere new (place, URL, user, clicks, for example `kagent UI (http://localhost:8084) as admin: left menu Agents, platform-assistant, New chat`); `- **Type:**` is what to enter (inline code; the runbook adds a copy button); `- **See:**` is the result first, then one sentence of why (the runbook dims it); `- **Click:**`, `- **Pick:**` (a dropdown) and `- **Point:**` for other actions, one action per bullet. A step that works in two places is two steps. Every step opens with a Go to, so each step reads on its own. When the place does not change, say so and name it: `- **Go to:** stay in Terminal 1 (lab folder).` or `stay in the step 2 chat, at the approval box`. The step after an optional or alternative step always gets the full place and user, since the presenter may have skipped it. Navigation stays inside the step, not a step of its own, so step numbers match what you show. The runbook colours these labels, so keep them exact.
- **Cleanup during the call:** every module that changes state (A1, R3, R4, K6, K7, K10) has a targeted Cleanup in its card (`./modules/run-module.sh <ID> --cleanup`), safe between modules. A new module that changes state gets one too. `reset.sh` is for before and after the call only: it recreates the agents but does NOT clear kagent chats (they persist in kagent's database) or the L5 and L7 budget counters; clear chats in the kagent UI (Select all, Delete all selected) and run each module's `--cleanup`.
- Fix what fails in the module itself, rerun, commit, push.

## Gotchas (learned the hard way)

- **AI injection guard (L3 webhook):** refuses prompts that ask the agent about its own tools or instructions, prompts that ask a model to repeat a card number, "download this URL", and system prompts with role-play wording ("You are a helpful assistant"). Use task questions ("Look up customer C-1001") and test every live prompt against the gateway three times before the call.
- **Self-hosted model (`auto`):** can return a Cloudflare `524` on slow turns. Agent beats on it need a "start a New chat" fallback in the walkthrough.
- **"MCP" to a model:** ask about "the Model Context Protocol (MCP)", or it may answer "Microsoft Certified Professional".
- **Enterprise kagent 1.x** lives in `solo-io/enterprise-kagent` (calendar versions). The `kagent-enterprise` 0.x repo is the old line; do not judge capability from it.
- **Claims:** anything about product capability is checked against source, docs or release notes before it goes in the walkthrough.

- **Opening local pages:** macOS `open` can drop a `#fragment` from a file URL. Tell the presenter to open the file and click **Walkthrough**, or use arrow keys, rather than relying on `#tour` in the path.
- **GitHub Pages caches:** after removing a page, check the URL returns 404 (`curl -sI`) before saying it is gone; a browser may still show a cached copy.
- **Template edits:** when deriving a template from a real deck, cut at the end of the slide stage, not the first closing tag. Leftover sections outside the stage render their speaker notes to the audience.

## Before committing to this repo

- `git diff --cached -U0 | grep -iE '<customer>|<attendee names>'` must be empty.
- No internal roadmap or product-status news (retirements, unreleased dates) in this repo; it is on GitHub.
- Stage only your paths; other workshops may have uncommitted work.
- Push to main is the norm for this repo; no PR needed.
