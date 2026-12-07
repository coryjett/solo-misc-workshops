# K7 · Build an agent in the UI

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K6](K6-kagent-sandbox-and-egress.md) · Next: [K8](K8-kagent-tracing.md)
<!-- nav:end -->

**Area:** Agents · **Time:** 5 min

## Framing

- Teams want to try agents without writing code or waiting on a platform ticket.
- Agents built ad hoc usually bring their own keys and their own access.
- Next: build one in the UI from shared parts the platform team already governs.

**Proves:** An agent is a template (model, prompt, tools) plus a harness (where it runs). Both pick from shared, governed parts: the gateway model and the gateway tools.

**Needs:** [S0](S0-preflight.md). Sign in to http://localhost:8084 as `admin` / `admin`.


## Steps

**1. The model**

- **Go to:** **admin window** (normal window, signed in as `admin`): left menu **Agents**.
- **Point:** the Overview diagram. A template plus a harness make an agent; each chat is a sandboxed session.
- **See:** **platform-assistant** in the list, **Ready**.

**2. Create the template**

- **Go to:** stay in the **admin window**: **Create**, **AgentTemplate** (direct: http://localhost:8084/agent-templates/new).
- **Type:** name `my-assistant`
- **Pick:** **Model configuration**: `kagent/via-gateway`
- **Type:** system prompt `Answer questions about company systems briefly, using your tools. Never guess.`
- **Click:** **Add an MCP server**, pick `kagent/governed-tools`, leave **All tools**.
- **Click:** **Create template**
- **See:** the template in the list. The tool list is empty on purpose: the gateway decides each user's tools at chat time ([K2](K2-kagent-same-agent-different-user.md)).

**3. Create the agent**

- **Go to:** stay in the **admin window**: **Create**, **Agent** (direct: http://localhost:8084/agents/new).
- **Type:** name `my-assistant`
- **Pick:** **Shared harness** `kagent-default`; **Template**: Reference, `my-assistant`.
- **Click:** **Create agent**
- **See:** status **Ready** in a few seconds.

**4. Use it**

- **Go to:** stay in the **admin window**: left menu **Agents**, **my-assistant**, **New chat**.
- **Type:** `Look up customer C-1001 and check stock of SKU-4471 at site-112.`
- **See:** a records call and an inventory call in one turn (admin may use every system).

## Say

- Nothing in this agent holds a key. Model and tools are the platform's shared, governed endpoints.
- The template is a Kubernetes resource, so the same agent can live in Git and roll out by GitOps.

## Notes

- Keep this exact prompt. The gateway's AI guard can read role-play wording such as "You are a helpful assistant" as an injection attempt and refuse the model call with 403.

## Cleanup

```bash
kubectl --context kind-agentic-demo -n kagent delete agent my-assistant --ignore-not-found
kubectl --context kind-agentic-demo -n kagent delete agenttemplate my-assistant --ignore-not-found
```
- Deletes only the agent and template built in this module; platform-assistant and its chats stay.
- Safe mid-demo. Do not use `./reset.sh` between modules: it recreates the agents mid-call. It does not clear chats; clear those in the kagent UI (agent page: Select all, then Delete all selected).

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K6](K6-kagent-sandbox-and-egress.md) · Next: [K8](K8-kagent-tracing.md)
<!-- nav:end -->
