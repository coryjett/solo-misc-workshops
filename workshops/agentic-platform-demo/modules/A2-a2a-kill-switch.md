# A2 · Stop an agent now: a kill switch at the gateway

<!-- nav:start -->
[All modules](README.md) · [A2A](README.md#a2a) · Previous: [A1](A1-a2a-who-calls-whom.md) · Next: [K1](K1-kagent-agents-on-the-platform.md)
<!-- nav:end -->

**Area:** A2A · **Time:** 4 min

## Framing

- An agent misbehaves: loops, leaks, or calls things it should not.
- Redeploying or editing the agent takes too long, and the agent's own code cannot be trusted to stop itself.
- Next: one policy at the gateway cuts one agent off, both ways, while every other agent keeps working.

**Proves:** One apply stops a single agent from sending or receiving any A2A call, takes effect in seconds, needs no change to any agent, and is undone by deleting it.

**Needs:** [S0](S0-preflight.md). [A1](A1-a2a-who-calls-whom.md) first helps (same three agents).

## Steps

**1. Normal traffic**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
a2a_send sales-dev agent-a "Check the status of order 4512"
```
- **See:** agent-a reaches agent-b and agent-c (agent-b to agent-c is denied by A1's baseline rule).

**2. Pull the switch on agent-b**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context kind-agentic-demo apply -f modules/files/a2-stop-agent-b.yaml
sleep 6
a2a_send sales-dev agent-a "Check the status of order 4512"
```
- **See:** `-> agent-b: DENIED by gateway (HTTP 403)`, while agent-c still answers agent-a.
- One policy, `Deny`, on the agent routes. Two rules:
  - `jwt.azp == 'agent-b'`: anything agent-b sends, with its own identity.
  - path starts with `/a2a/agent-b`: anything sent to agent-b, by anyone.
- A `Deny` wins over every `Allow` on the route, so no other policy changes.
- Show it: `modules/files/a2-stop-agent-b.yaml`.

**3. Nobody gets through, not even an admin**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
AT=$(are_token admin)
curl -s -o /dev/null -w 'agent-a: %{http_code}\n' -H "Authorization: Bearer $AT" $GW_URL/a2a/agent-a/.well-known/agent-card.json
curl -s -o /dev/null -w 'agent-b: %{http_code}\n' -H "Authorization: Bearer $AT" $GW_URL/a2a/agent-b/.well-known/agent-card.json
```
- **See:** `agent-a: 200`, `agent-b: 403`. The switch is per agent, not per user.

**4. Turn it back on**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context kind-agentic-demo delete -f modules/files/a2-stop-agent-b.yaml
sleep 6
a2a_send sales-dev agent-a "Check the status of order 4512"
```
- **See:** agent-b answers again. Nothing was redeployed, so nothing needs to restart.

## Say

- The switch sits where every call already goes, so it works even if the agent itself is compromised.
- Each agent has its own identity, so the switch is one agent wide: the rest of the fleet keeps running.
- It is a Kubernetes resource: apply it from GitOps, a runbook, or an alert handler, and the audit trail shows who pulled it.
- Pair it with budgets ([L5](L5-llm-cost-and-budgets.md)) and tracing ([K8](K8-kagent-tracing.md)) to decide when to pull it.

## Don't claim

- A built-in "kill" button in a UI: this is a policy, applied with kubectl or GitOps.
- Stopping a kagent agent this way: kagent agents call the gateway with the signed-in user's token, so the gateway cannot single out the agent by identity. Remove or change the agent in kagent instead.
- That it stops work the agent does without the gateway: only traffic through the gateway is cut.

## Cleanup

```bash
kubectl --context kind-agentic-demo -n agentgateway-system delete enterpriseagentgatewaypolicy a2-stop-agent-b --ignore-not-found
```
- Back to the baseline. `reset.sh` also removes it.

<!-- nav:start -->
[All modules](README.md) · [A2A](README.md#a2a) · Previous: [A1](A1-a2a-who-calls-whom.md) · Next: [K1](K1-kagent-agents-on-the-platform.md)
<!-- nav:end -->
