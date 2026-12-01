# K5 · Who may build agents, who may only use them

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K4](K4-kagent-approval-before-change.md) · Next: [K6](K6-kagent-sandbox-and-egress.md)
<!-- nav:end -->

**Area:** Agents · **Time:** 4 min

## Framing

- Not everyone who uses an agent should be able to change what it does.
- Agent platforms often have one admin role, or none.
- Next: three IdP groups, three levels of access in kagent.

**Proves:** `EnterpriseKagentRBACPolicy` maps the same Keycloak groups to kagent access: admins manage everything, writers chat, readers only look.

**Needs:** [S0](S0-preflight.md), [K1](K1-kagent-agents-on-the-platform.md).


## Steps

**1. Show the policies**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context kind-agentic-demo -n kagent get enterprisekagentrbacpolicies
grep -n -A3 'principals' deploy/kagent-lab.yaml
```
- **See:** `platform-admins` (are-admins): everything. `agent-users` (are-writers): view and chat. `agent-viewers` (are-readers): view and traces.

**2. auditor (are-readers), optional**

- **Go to:** the **eng-dev window**, signed out and back in as `auditor`: left menu **Agents**, **platform-assistant**.
- Skip it to keep fewer windows: step 3 alone shows build vs use.
- **Click:** **New chat**
- **See:** "Could not start this conversation · Not authorized".
- Sign out and back in as `eng-dev` for step 3.

**3. eng-dev (are-writers)**

- **Go to:** **eng-dev window** (incognito window, signed in as `eng-dev`): left menu **Agents**, **Create**, **AgentTemplate**.
- **Type:** name `eng-test`
- **Click:** **Create template**
- **See:** "Could not create the agent template · Not authorized". eng-dev can still chat ([K2](K2-kagent-same-agent-different-user.md)): use, not build.

## Say

- Groups come from the IdP: Entra ID, Okta, Keycloak. One group change updates access to the registry, the gateway and kagent.

## Cleanup

None.

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K4](K4-kagent-approval-before-change.md) · Next: [K6](K6-kagent-sandbox-and-egress.md)
<!-- nav:end -->
