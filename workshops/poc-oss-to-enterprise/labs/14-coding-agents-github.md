# 14 · Coding agents and GitHub

Claude Code and Codex use models and tools only through the gateway, as the signed-in Entra user, and GitHub tools run with each user's own GitHub credential.

**Time:** 90 min · **Proves:** Claude Code and Codex through the gateway; GitHub tools per user

## Goal

- Claude Code and Codex send model traffic to the gateway; provider keys stay in the gateway.
- Only Entra groups you allow can use them (developer: 200, user group: 403).
- Both clients use one governed MCP URL (part 05) for tools.
- GitHub's MCP server sits behind the gateway; each user connects their own GitHub account once, and the gateway injects that credential per call.
- Success: model and tool calls from both clients appear in the gateway log under the user's name; a GitHub tool call returns that user's GitHub data.

## Before you start

- Parts 04, 05 and 08 done (Entra tokens, `entra-jwks` backend, governed MCP at `/mcp`, Secret `openai-key`).
- Part 11 or 08 identity attributes on the access log, so lines show `user`.
- Claude Code and the Codex CLI installed on a test machine.
- For GitHub (steps 5 to 7): rights to register a GitHub OAuth app, a PostgreSQL database for the identity service, and the agentgateway UI signing users in with Entra.
- After part 03: the identity service settings in step 5 are Helm values of the `enterprise-agentgateway` release. Put them in its values file in Git (see the README).
- `source env.sh`. This part uses `GATEWAY_NS`, `GATEWAY_NAME`, `GW_URL`, `ENTRA_ISSUER`, `AGW_ENT_NS` and `TENANT_ID` from it, and `DEV_TOKEN` and `USER_TOKEN` from part 04 in your shell.
- New variables in this part:

```bash
export CLAUDE_MODEL="claude-haiku-4-5"            # a model your Anthropic account serves
export AGW_UI_URL="https://agw-ui.example.internal" # address users open for the agentgateway UI
export UI_TOKEN_AUDIENCE=""                        # aud of the UI login token (Entra app of the UI)
export GITHUB_CLIENT_ID=""                         # from your GitHub OAuth app (step 5)
# Secrets: export in your shell only
export ANTHROPIC_PROVIDER_KEY=""  GITHUB_CLIENT_SECRET=""
```

## Steps

**1. Model routes for coding agents**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" create secret generic anthropic-secret \
  --from-literal=Authorization="$ANTHROPIC_PROVIDER_KEY"
envsubst < manifests/14-coding-agents.yaml | kubectl --context "$KCTX" apply -f -
claude_ping() {  # token: prints the HTTP status of one small Messages call
  curl -s -o /dev/null -w '%{http_code}\n' "$GW_URL/claude/v1/messages" \
    -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -H 'anthropic-version: 2023-06-01' \
    -d "{\"model\":\"$CLAUDE_MODEL\",\"max_tokens\":32,\"messages\":[{\"role\":\"user\",\"content\":\"Say hi\"}]}"
}
echo "user group: $(claude_ping "$USER_TOKEN")"
echo "dev group:  $(claude_ping "$DEV_TOKEN")"
```

- **See:** `user group: 403`, `dev group: 200`. Group rule from Entra, enforced at the gateway.
- The Entra token is removed after validation; Anthropic sees only the gateway's key.

**2. Claude Code through the gateway**

- **Run:**

```bash
unset ANTHROPIC_API_KEY
export ANTHROPIC_BASE_URL="$GW_URL/claude"
export ANTHROPIC_AUTH_TOKEN="$DEV_TOKEN"     # sent as Authorization: Bearer
claude -p "Reply with the word ready"
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs deploy/"$GATEWAY_NAME" --since=2m \
  | grep 'route=.*coding-agents' | tail -2
```

- **See:** `ready`, then log lines with `http.path=/v1/messages`, `gen_ai.provider.name=anthropic`, token counts and `user=<the developer>`.
- Entra access tokens expire after about an hour. For daily use, a Claude Code `apiKeyHelper` script that prints a fresh token (for example from `az account get-access-token`) replaces the static variable.
- `ANTHROPIC_AUTH_TOKEN` and `apiKeyHelper` are Claude Code settings documented by Anthropic. _Unverified_ with Entra tokens.

**3. Codex through the gateway**

- **Run:**

```bash
mkdir -p ~/.codex
cat > ~/.codex/agentgateway.config.toml <<EOF
model_provider = "agentgateway"
[model_providers.agentgateway]
name = "OpenAI via agentgateway"
base_url = "${GW_URL}/codex/v1"
wire_api = "responses"
env_key = "AGENTGATEWAY_API_KEY"
EOF
export AGENTGATEWAY_API_KEY="$DEV_TOKEN"    # Codex sends it as a bearer credential
codex --profile agentgateway "Reply with the word ready"
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs deploy/"$GATEWAY_NAME" --since=2m \
  | grep 'http.path=/v1/responses' | tail -2
```

- **See:** `ready`, then `http.status=200 http.path=/v1/responses` with the developer's `user`.
- For refresh, Codex supports a command-backed bearer token (`model_providers.agentgateway.auth`): an organization-owned helper that acquires and refreshes the Entra token. Codex has no built-in Entra sign-in.
- Codex may warn that model metadata is not found (it probes `/v1/models`). Traffic still routes.

**4. Tools: one governed MCP URL**

- **Run:**

```bash
claude mcp add --transport http governed "$GW_URL/mcp"
claude    # then type /mcp, pick "governed", and sign in with Entra in the browser
```

- **See:** Claude Code signs in through the gateway's Entra bridge from part 05 and lists the tools the developer's groups allow.
- For Codex, add the same URL as an MCP server in `~/.codex/config.toml` (see the Codex MCP documentation for the exact keys and its sign-in support). _Unverified._
- Tool calls show in the gateway log with `mcp_tool` and `user`, next to the model calls from steps 2 and 3.

**5. GitHub OAuth app and the identity service** _Entra tenant_

- GitHub needs its own OAuth app. Entra cannot issue GitHub tokens, and on-behalf-of (part 06) does not apply to GitHub.
- Register a GitHub OAuth app. Callback URL: `${AGW_UI_URL}/api/connectors/v1/callback`.
- Set up the identity service as in "Set up the identity service": PostgreSQL and its URL Secret, `installIdentityConfigCRD=true` on the CRD chart, `identity.enabled=true`, and the UI with `ui.features.connectors: true` signing users in with Entra (`ui.oidc.issuer` = `$ENTRA_ISSUER`).
- **Run:**

```bash
envsubst < manifests/14-identity-config.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$AGW_ENT_NS" get enterpriseidentityconfig default \
  -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}{"\n"}{end}'
kubectl --context "$KCTX" -n "$GATEWAY_NS" create secret generic github-oauth-client \
  --from-literal=client_secret="$GITHUB_CLIENT_SECRET"
```

- **See:** `Accepted=True` and the other conditions `True`. The identity service trusts Entra tokens for the gateway API and for the UI login.
- The UI backend forwards the UI login token to the identity service; if the UI audience is missing from `audiences`, the Connectors page fails with 401.

**6. GitHub MCP with per-user credentials**

- **Run:**

```bash
envsubst < manifests/14-github-connector.yaml | kubectl --context "$KCTX" apply -f -
. manifests/05-mcp-helpers.sh
curl -s "$GW_URL/github/mcp" -H "Authorization: Bearer $DEV_TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"url":{}}},"clientInfo":{"name":"curl","version":"0"}}}' \
  | sed -n 's/^data: //p' | jq -r .result.instructions
mcp_tools "$DEV_TOKEN" /github/mcp | head
```

- **See:**
  - `GitHub requires authorization: <AGW_UI_URL>/connectors?audience=...`: the developer has not connected GitHub yet.
  - `tools/list` is empty: tools of unconnected targets are left out.

**7. Connect once, then call as yourself**

- Open the link from step 6 (or `${AGW_UI_URL}/connectors`), sign in with Entra as the developer, click **Connect** on **GitHub**, approve at GitHub.
- **Run:**

```bash
mcp_tools "$DEV_TOKEN" /github/mcp | head
mcp_call "$DEV_TOKEN" /github/mcp github_get_me '{}' | jq -r '.result.content[0].text' | head -5
mcp_tools "$USER_TOKEN" /github/mcp | head      # the user group is not allowed on this route
```

- **See:**
  - GitHub tools, prefixed `github_`.
  - The developer's own GitHub login from `github_get_me` (tool names come from GitHub's server; use one from the list if this one differs).
  - Nothing for the user-group token: the route denies it (403).
- Each user's GitHub token is stored by the identity service and injected per call; Claude Code, Codex or an agent never sees it.

**8. Coding agents inside kagent: what to use**

- kagent's `claude` and `codex` harnesses reject `tokenPassthrough` on both ModelConfig and RemoteMCPServer, so they cannot call the gateway as the end user.
- For per-user identity, use the local clients (steps 2 to 4) or a Go-runtime kagent agent with `tokenPassthrough` (part 08).
- A `claude` or `codex` harness agent can still use the gateway with its own identity (`actorJwt`, part 08), which names the namespace and session, not the user.

## Check

- `/claude` and `/codex` return 200 for the developer group and 403 for the user group.
- Claude Code and Codex prompts appear in the gateway log with the developer's `user`.
- `github_get_me` returns the connected developer's own GitHub account; before connecting, `tools/list` is empty and the session carries the connect link.

## Roll back

```bash
envsubst < manifests/14-github-connector.yaml | kubectl --context "$KCTX" delete -f - --ignore-not-found
envsubst < manifests/14-coding-agents.yaml | kubectl --context "$KCTX" delete -f - --ignore-not-found
kubectl --context "$KCTX" -n "$GATEWAY_NS" delete secret anthropic-secret github-oauth-client --ignore-not-found
claude mcp remove governed
rm -f ~/.codex/agentgateway.config.toml
unset ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN AGENTGATEWAY_API_KEY
```

- Identity service: keep it if you plan to use connectors after the POC. Deleting the EnterpriseIdentityConfig or the CRD stops every connector; see "Set up the identity service" before you remove it.
- Revoke the test grant at GitHub (**Settings > Applications**) or through the connectors API.

## Notes

- Interactive elicitation (the older per-user credential flow, "Elicit a GitHub credential") is deprecated in 2026.11.1 in favor of connectors. This part uses connectors.
- Connectors are not supported on `custom` MCP targets. Renaming the backend or target changes the grant audience; users connect again.
- `/claude` and `/codex` with a URL rewrite are this part's layout, chosen so they sit beside part 08's models; the client docs use a `/` route. _Unverified._
- The Anthropic backend uses no pinned model, so Claude Code chooses models. Pin one (`anthropic.model`) or add an authorization rule on the model if only some models are allowed.
- Budgets from part 12 apply here too: coding agents are often the largest LLM spend per user.
- For production, add the GitHub target (with its `entConnector`) to the part 05 `governed-mcp` backend, so developers keep one MCP URL. This part keeps it separate to leave part 05 untouched.
- _Unverified:_ the identity service with Entra (issuer, audiences, UI login). It follows the Keycloak-based guide.
- GitHub OAuth scopes (`read:user`, `repo`) decide what the tools can do; choose the smallest set your developers need.

## References

- [Claude Code (LLM clients)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/llm/clients/claude-code/)
- [Codex (LLM clients)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/llm/clients/codex/)
- [Claude Code (MCP clients)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/mcp/clients/claude-code/)
- [Connectors](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/)
- [Add a connector to a backend](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/configure/)
- [Authorize and use connectors](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/connectors/use/)
- [Set up the identity service](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/identity-service/setup/)
- [Elicit a GitHub credential](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/elicitation/interactive/github/) (deprecated flow)
- [Agent harness (kagent)](https://docs.solo.io/kagent/latest/agents/agent-harness/)
