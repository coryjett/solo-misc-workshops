# L2 · Model access by identity

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [L1](L1-llm-routing-failover.md) · Next: [L3](L3-llm-prompt-guard.md)
<!-- nav:end -->

**Area:** LLM · **Time:** 3 min

## Framing

- Organizations need to restrict expensive premium models to specific user groups.
- Enforcing these limits consistently across different applications is challenging to manage.
- Next: the premium model answers one team and refuses another.

**Proves:** Premium models are locked per group; the same client gets different models depending on who calls.

**Needs:** [S0](S0-preflight.md).

## Steps

**1. Ask for the premium model as eng-dev**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/chat.py eng-dev gpt-4.1-mini 'hi'
```
- **See:** `model_authorization_denied`. eng-dev may not use it.

**2. Same model as admin**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/chat.py admin gpt-4.1-mini 'In one sentence, what is the Model Context Protocol (MCP)?'
```
- **See:** an answer. The admin's group allows it.

**3. Same thing in the UI**

- **Go to:** Solo UI (http://localhost:8082).
- **See:** **Dashboard** shows admin's gpt-4.1-mini call; the refused one does not.
- **Go to:** Terminal 2 (live log).
- **See:** the 403 from step 1.

**4. The identity config**

- **Go to:** your editor: `gateway/41-llm-identity.yaml`.
- **See:** every request through the gateway (MCP and LLM) must carry a valid IdP token.

## Say

- Token budgets and rate limits key on the same identity (user, team).

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [LLM](README.md#llm) · Previous: [L1](L1-llm-routing-failover.md) · Next: [L3](L3-llm-prompt-guard.md)
<!-- nav:end -->
