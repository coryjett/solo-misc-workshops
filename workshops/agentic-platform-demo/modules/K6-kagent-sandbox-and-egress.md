# K6 · Sandboxed agents: no outbound access until a policy allows it

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K5](K5-kagent-who-may-build-and-use.md) · Next: [K7](K7-kagent-build-an-agent.md)
<!-- nav:end -->

**Area:** Agents · **Time:** 5 min

## Framing

- Agents run code: shell commands, scripts, downloads.
- An agent that can reach the internet can leak whatever it can read.
- Next: a gVisor sandbox with no egress, then one host allowed by policy.

**Proves:** Each session runs in a gVisor sandbox on Agent Substrate; outbound traffic goes through an egress proxy that only allows the model, the tools and hosts an EgressPolicy names.

**Needs:** [S0](S0-preflight.md), [K1](K1-kagent-agents-on-the-platform.md). Sign in as `admin` / `admin`.


## Steps

**1. Which sandbox is this?**

- **Go to:** **admin window** (normal window, signed in as `admin`): left menu **Agents**, **platform-assistant**, **New chat**.
- **Type:** `What Linux kernel release is this sandbox running? Use bash to run uname -r.`
- **See:** `4.19.0-gvisor`. The agent's code runs in a gVisor sandbox, not on the node's kernel.

**2. Try the internet**

- **Go to:** stay in the **admin window**, on **platform-assistant**.
- **Click:** **New chat**
- **Type:** `Check connectivity from your sandbox with bash: for h in example.com www.google.com; do wget -q --spider https://$h && echo "$h reachable" || echo "$h unreachable"; done`
- **See:** `example.com unreachable`, `www.google.com unreachable`. No egress by default.

**3. Create an egress policy**

- **Go to:** **admin window** (normal window, signed in as `admin`): left menu **Policies**, **Create egress policy** (direct: http://localhost:8084/policies/egress/new).
- **Type:** name `allow-example-com`
- **Type:** origin `https://example.com`
- **Click:** **Create policy**
- **See:** `allow-example-com` in the policy list.

**4. Attach it to the agent**

- **Go to:** stay in the **admin window**: left menu **Agents**, **platform-assistant**, **Edit agent** (direct: http://localhost:8084/agents/kagent/platform-assistant/edit).
- **Pick:** **Egress policies**: `allow-example-com`
- **Click:** **Save agent**
- **See:** the agent back to **Ready** in a few seconds.

**5. Try again**

- **Go to:** stay in the **admin window**: left menu **Agents**, **platform-assistant**, **New chat**.
- **Type:** the same connectivity message as step 2.
- **See:** `example.com reachable`, `www.google.com unreachable`.

## Say

- Models and tools need no rule: kagent derives them from the template. Everything else is denied until named.
- The same proxy carries the user's token to the gateway, so the sandbox never holds a credential.
- A prompt like "download this URL" never even reaches the model: the gateway's AI guard ([L3](L3-llm-prompt-guard.md)) refuses it as possible exfiltration. Two layers, model side and network side.

## Cleanup

```bash
kubectl --context kind-agentic-demo -n kagent patch agent platform-assistant --type merge -p '{"spec":{"egressPolicyRefs":null}}'
kubectl --context kind-agentic-demo -n kagent delete egresspolicy allow-example-com --ignore-not-found
```
- Detaches and deletes only this module's egress policy; new chats are blocked again. Chats and other agents stay.
- Safe mid-demo. Do not use `./reset.sh` between modules: it recreates the agents mid-call. It does not clear chats; clear those in the kagent UI (agent page: Select all, then Delete all selected).

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K5](K5-kagent-who-may-build-and-use.md) · Next: [K7](K7-kagent-build-an-agent.md)
<!-- nav:end -->
