# 05 · MCP servers through the gateway

One governed MCP endpoint federates several MCP servers and a REST API, filters tools by Entra group, and lets developers sign in without handling tokens.

**Type:** Do · **Time:** 90 min · **Proves:** One governed MCP endpoint; tools by group; developers connect without handling tokens

## Goal

- One URL, `${GW_URL}/mcp`, serves tools from two MCP servers and one REST API (through its OpenAPI schema).
- Each Entra group sees and can call only its tools. The same rule filters `tools/list` and rejects `tools/call`.
- Optional guardrails apply to everyone, admins included.
- Claude Code and VS Code connect with only the URL. Entra sign-in happens in the browser; nobody copies a token.
- Success: two users in different groups get different tool lists from the same endpoint.

## Before you start

- Lab 04 done: `entra-jwks` backend exists; `DEV_TOKEN` and `USER_TOKEN` work (re-run lab 04 step 3 if they expired, after about an hour).
- `source env.sh`. This lab uses `GATEWAY_NS`, `GW_URL`, `ENTRA_ISSUER`, `TOOLS_NS` (namespace for the sample systems) and `MCP_CLIENT_ID` (see **What your Entra tenant needs**) from it. No other new variables.
- To use your own MCP servers, replace the targets in `manifests/05-governed-mcp.yaml`. Keep one target per system.

### What your Entra tenant needs

- **MCP client app:** single tenant; its client ID in `MCP_CLIENT_ID`.
  - Platform **Mobile and desktop applications** (public client, PKCE), with no **Web** redirect. A Web redirect makes it a confidential client, and Entra then asks for a secret that MCP clients do not have.
  - Redirect URIs (the path must match exactly; Entra ignores the port of a loopback URI):
    - Claude Code: `http://localhost/callback`
    - MCP Inspector: `http://localhost/oauth/callback` and `http://localhost/oauth/callback/debug`
    - VS Code: its callback URI from the VS Code MCP documentation. _Unverified._
  - Delegated permission `access_as_user` on the gateway API app (`API_CLIENT_ID`), with admin consent granted.
- Set these up with your Entra administrator; see References.

## Steps

**1. Deploy the sample systems**

- `everything`: MCP reference server, Streamable HTTP.
- `fetcher`: MCP server, SSE.
- `petstore`: plain REST API. The gateway turns each OpenAPI operation into a tool.
- **Run:**

```bash
envsubst < manifests/05-sample-tools.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$TOOLS_NS" rollout status deploy/mcp-server-everything --timeout=180s
kubectl --context "$KCTX" -n "$TOOLS_NS" rollout status deploy/mcp-website-fetcher
kubectl --context "$KCTX" -n "$TOOLS_NS" rollout status deploy/petstore
```

- **See:**
  - Three deployments `successfully rolled out`.
  - `configmap/petstore-schema created` in `$GATEWAY_NS`.

**2. Federate them behind one endpoint**

- `EnterpriseAgentgatewayBackend` with `entMcp` and three targets: `StreamableHTTP`, `SSE`, `OpenAPI`.
- Tool names get the target name as a prefix, such as `petstore_findPets`.
- **Run:**

```bash
envsubst < manifests/05-governed-mcp.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaybackend governed-mcp \
  -o jsonpath='{range .status.conditions[*]}{.type}={.status}{"\n"}{end}'
```

- **See:**
  - `Accepted=True`.
  - Until step 3 only the Gateway-wide `entra-jwt` from lab 04 protects `/mcp`: a valid token, no MCP sign-in, no group rule. If you narrowed `entra-jwt` to selected routes, `/mcp` is open until step 3.

**3. Turn on Entra sign-in for MCP clients**

- `jwtAuthentication.mcp.provider: Entra` makes the gateway:
  - serve the OAuth discovery documents MCP clients look for;
  - strip the RFC 8707 `resource` parameter, which Entra rejects (`AADSTS9010010`);
  - answer Dynamic Client Registration with `MCP_CLIENT_ID`, because Entra has no DCR.
- On v2026.11.1, `jwtAuthentication.mcp` has no client secret field. The sign-in client is a public client; the gateway injects no secret.
- The same policy allows only the three POC groups to connect at all.
- **Run:**

```bash
envsubst < manifests/05-mcp-signin.yaml | kubectl --context "$KCTX" apply -f -
curl -si -X POST "$GW_URL/mcp" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}' \
  | grep -i -E '^HTTP|www-authenticate'
curl -s "$GW_URL/.well-known/oauth-protected-resource/mcp" | jq '{resource, authorization_servers, scopes_supported}'
curl -s "$GW_URL/.well-known/oauth-authorization-server/mcp" \
  | jq '{authorization_endpoint, token_endpoint, registration_endpoint, code_challenge_methods_supported}'
```

- **See:**
  - `HTTP/1.1 401` with `www-authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/mcp"`.
  - `authorization_servers` points at the gateway, not at `login.microsoftonline.com`.
  - All three endpoints point back to the gateway; `code_challenge_methods_supported` is `["S256"]`.
  - Behind a load balancer that rewrites the host, the URLs may show the internal address. Then set `authorizationServers` to the one external URL (see Notes).

**4. Filter tools by group**

| Group | Tools |
|---|---|
| Admins | Everything |
| Developers | `everything_*`, `petstore_*` |
| Users | `fetcher_*`, and the read-only `petstore_find*` |

- **Run:**

```bash
envsubst < manifests/05-tool-authz.yaml | kubectl --context "$KCTX" apply -f -
```

- **See:**
  - `enterpriseagentgatewaypolicy.enterpriseagentgateway.solo.io/governed-mcp-tool-authz created`.

**5. Optional: guardrails for everyone**

- Rejects any tool whose name contains `delete` or `Delete`, even for admins.
- Masks e-mail addresses in tool results.
- **Run:**

```bash
envsubst < manifests/05-guardrails.yaml | kubectl --context "$KCTX" apply -f -
```

- **See:**
  - An admin calling `petstore_deletePet` gets `Blocked by policy: destructive tools are not available to AI clients`.

**6. Connect Claude Code and VS Code** _Entra tenant_

- Developers configure the URL only: no client ID, no secret, no token.
- **Run:**

```bash
claude mcp add governed --transport http "$GW_URL/mcp"
claude mcp list
```

VS Code (`settings.json`, with your `$GW_URL/mcp`):

```json
{ "mcp": { "servers": { "governed": { "url": "https://agents.example.internal/mcp" } } } }
```

- **See:**
  - Claude Code shows the server as needing authentication. Run `/mcp` in Claude Code, choose the server, sign in with Microsoft in the browser.
  - After sign-in the tool list matches the user's group.
  - A token that expires is refreshed by the client, not by the user. _Unverified:_ check with your client version.

## Check

- **Run:**

```bash
. manifests/05-mcp-helpers.sh
echo "developer:"; mcp_tools "$DEV_TOKEN"
echo "user:";      mcp_tools "$USER_TOKEN"
mcp_call "$USER_TOKEN" /mcp everything_echo '{"message":"hi"}' | jq '.error // .result.isError // "allowed"'
```

- **See:**
  - The developer list has `everything_*` and `petstore_*` tools, no `fetcher_*`.
  - The user list has `fetcher_*` and `petstore_findPets`, `petstore_findPetById`, nothing else.
  - The user's direct call to `everything_echo` is rejected, even though the user knows its name.
  - Same endpoint, same URL, different tools: that is the proof.

## Roll back

```bash
for f in 05-guardrails 05-tool-authz 05-mcp-signin 05-governed-mcp 05-sample-tools; do
  envsubst < manifests/$f.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
done
claude mcp remove governed
```

## Notes

- **Public client only on Kubernetes today.** `jwtAuthentication.mcp` (the recommended place) has `provider`, `clientId` and `resourceMetadata`, no secret. The deprecated backend-level `backend.mcp.authentication` has a `clientSecretRef` that the gateway injects into proxied token requests, for confidential Entra clients. _Unverified:_ that path.
- **Discovery paths must be on the route.** Without the two `/.well-known/...` matches, clients fail with `Dynamic Client Registration rejected (HTTP 404)`.
- **Do not set `authorizationServers` to Entra.** Clients then skip the bridge and fail with `does not support dynamic client registration` or `AADSTS9010010`.
- **External URL differs from what the gateway sees?** Set `mcp.resourceMetadata.authorizationServers` to exactly one external URL of the MCP route, such as `https://agents.example.internal/mcp`.
- **Redirect URI errors:** `AADSTS50011` means a missing callback path. `AADSTS7000218` means the app is treated as confidential: its redirects must be on the **Mobile and desktop applications** platform.
- **One app or two.** The Solo docs test a single app that is both the API and the MCP client. A separate public client, as here, is standard Entra practice. _Unverified:_ the separate client with the gateway's sign-in bridge.
- **Sign-in works but 401:** decode the token; `iss` must equal `ENTRA_ISSUER`. A `sts.windows.net` issuer means the API app still issues v1 tokens.
- **Sign-in works but 403:** the user is in none of the three groups, or the token has no `groups` claim (overage, see lab 04).
- **`tools/list` is filtered per caller.** Tools a user may not call are absent, not greyed out.
- **Guardrails run after authorization** and for every caller. They are data rules, not access rules.
- **Search and Code tool modes** (lab 13) need the same authorization and guardrail policies on their own backend.
- **OpenAPI schema:** a broken schema is accepted by the control plane but makes new proxy pods fail to start. Validate before applying.
- **Agents (kagent) use the same endpoint in lab 08**, with the user's token passed through.
- **This route has its own `jwtAuthentication`**, which replaces the Gateway-wide `entra-jwt` from lab 04 on `/mcp`. When lab 08 adds the kagent audience to `entra-jwt`, add it to `governed-mcp-signin` as well.

## References

- Set up Microsoft Entra ID (MCP auth): https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/entra/
- About MCP auth: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/auth/about/
- Control access to tools: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/tool-access/
- OpenAPI: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/openapi/
- Set up CEL guardrails: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/mcp/guardrails/cel/
- Claude Code (MCP client): https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/mcp/clients/claude-code/
- VS Code (MCP client): https://docs.solo.io/agentgateway/kubernetes/2026.11.1/integrations/mcp/clients/vscode/
- CEL expressions: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/reference/cel/
- Register an application in Microsoft Entra ID: https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app
- Configure a client application to access a web API: https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-access-web-apis
