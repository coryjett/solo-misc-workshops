# K2 · Same agent, different user, different tools

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K1](K1-kagent-agents-on-the-platform.md) · Next: [K3](K3-kagent-gateway-policy-follows-the-agent.md)
<!-- nav:end -->

**Area:** Agents · **Time:** 4 min

## Framing

- One shared agent usually means one service account with the union of everyone's access.
- That turns the agent into the easiest way around access control.
- Next: one agent, two users, each gets exactly their own tools.

**Proves:** The gateway's per-user tool rules ([G1](G1-mcp-per-team-tools.md)) apply to an agent's tool calls, because the agent calls as the signed-in user.

**Needs:** [S0](S0-preflight.md), [K1](K1-kagent-agents-on-the-platform.md). A private browser window per user, or one window plus the terminal (step 2, terminal option).


## Steps

**1. eng-dev looks up a customer**

- **Go to:** **eng-dev window** (incognito window, signed in as `eng-dev`): left menu **Agents**, **platform-assistant**, **New chat**.
- **Type:** `Look up customer C-1001.`
- **See:** a `records_lookup_customer` call, `Jordan Rivera`, personal details masked.

**2. sales-dev asks the same agent**

- **Go to:** the **eng-dev window**, signed out and back in as `sales-dev` (or skip to the terminal option below): left menu **Agents**, **platform-assistant**, **New chat**.
- **Type:** `Look up customer C-1001.`
- **See:** the agent says it cannot reach the records system. For sales-dev that tool does not exist.
- **Click:** **New chat**
- **Type:** `How many units of SKU-4471 are at site-112?`
- **See:** an `inventory_check_stock` call, `38 units`.
- Sign out and back in as `eng-dev` before the next module.

**2, terminal option (fewer windows)**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py sales-dev list
```
- **See:** only `inventory_*` and `opsapi_*` tools. The same gateway rule the agent hits for sales-dev.

**3. Show who the gateway saw**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context kind-agentic-demo -n agentgateway-system logs deploy/mcp-gateway --since=10m \
  | grep -E 'protocol=(mcp|llm)' | grep -oE 'protocol=[a-z]+|user="[a-z-]+"|http.status=[0-9]+' | paste - - - | tail -6
```
- **See:** each agent call logged under the person: `user="eng-dev"`, and `user="sales-dev"` if step 2 ran in the UI.

## Say

- Same agent, same template. The difference comes from the user's groups in Keycloak, checked by the gateway on every call.
- Engineering's rule: records plus the ops API. Sales: inventory plus the ops API. One CEL rule, written once for people and agents.

## Cleanup

None: chats stay in each user's history; only their owner sees them.

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K1](K1-kagent-agents-on-the-platform.md) · Next: [K3](K3-kagent-gateway-policy-follows-the-agent.md)
<!-- nav:end -->
