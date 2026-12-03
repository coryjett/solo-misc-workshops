# 06 · On-behalf-of through Entra

The gateway trades the user's Entra token for a new Entra token for each downstream service, so downstream calls carry the user and the gateway holds no standing access.

**Type:** Do · **Time:** 75 min · **Proves:** Downstream calls carry an Entra-issued delegated token; no standing access

## Goal

- A user calls an MCP endpoint with a token for the gateway API (the mid-tier).
- The gateway runs Entra on-behalf-of (OBO) with the `entTokenExchange.entra` preset.
- Entra, not the gateway, mints the downstream token.
- Two targets: your own downstream API (`access_as_user` scope) and Microsoft Graph (profile and OneDrive read).
- Success: the downstream service receives an Entra token whose `aud` is the downstream app and whose `oid` is the user. The mid-tier app has delegated permissions only.

## Before you start

- Lab 04 done: `entra-jwks` backend, `DEV_TOKEN` (refresh it if older than about an hour).
- Lab 05 step 1 done (namespace `$TOOLS_NS` exists), and `manifests/05-mcp-helpers.sh` available.
- `MIDTIER_CLIENT_ID` equals `API_CLIENT_ID` (the default in `env.example`). The user token's `aud` must be this app.
- Egress from `$TOOLS_NS` to `graph.microsoft.com`, and from the gateway proxy to `login.microsoftonline.com`.
- `source env.sh`. This lab uses `GATEWAY_NS`, `GW_URL`, `ENTRA_ISSUER`, `TOOLS_NS`, `DOWNSTREAM_APP_ID` (step 1) and `MIDTIER_CLIENT_SECRET` (step 2; skip it if you use a certificate) from it. No other new variables.

How it flows:

```text
user token (aud = mid-tier)          OBO token (aud = downstream, same user)
client ──────────────────────▶ gateway ──────────────────────▶ downstream MCP server
                                  │  ▲
            jwt-bearer assertion, │  │ new token minted by Entra
            mid-tier credentials  ▼  │
                             login.microsoftonline.com
```

## Steps

**1. Register the downstream API app** _Entra tenant_

- New registration, single tenant, no redirect URI. Client ID into `DOWNSTREAM_APP_ID`.
- **Expose an API**: Application ID URI `api://<client-id>`; scope `access_as_user`, consent by admins and users.
- **Manifest**: pick the token version your downstream service validates. `2` gives `aud` = bare client ID; `null`/`1` gives `aud` = `api://<client-id>`.
- **Run:**

```bash
az ad app show --id "$DOWNSTREAM_APP_ID" \
  --query '{uri: identifierUris, scopes: api.oauth2PermissionScopes[].value, version: api.requestedAccessTokenVersion}' -o json
```

- **See:**
  - `uri` is `["api://<DOWNSTREAM_APP_ID>"]`; `scopes` has `access_as_user`.

**2. Give the mid-tier app delegated permissions and a credential** _Entra tenant_

- On the mid-tier app (`MIDTIER_CLIENT_ID`), **API permissions > Add a permission**:
  - **My APIs** > downstream app > **Delegated** > `access_as_user`.
  - **Microsoft Graph** > **Delegated** > `User.Read` and `Files.Read` (SharePoint sites: `Sites.Read.All`, check in your tenant).
- **Grant admin consent**. Without it, the exchange fails with `AADSTS65001`.
- Do **not** add any **Application** permissions. That is what "no standing access" means here.
- Credential, one of:
  - **Client secret**: **Certificates & secrets > New client secret**, value into `MIDTIER_CLIENT_SECRET`.
  - **Certificate**: upload the certificate of an RSA key pair under **Certificates**. Keep `entra-obo.crt` and `entra-obo.key` locally.
- **Run:**

```bash
az ad app show --id "$MIDTIER_CLIENT_ID" \
  --query 'requiredResourceAccess[].{api: resourceAppId, types: resourceAccess[].type}' -o json
```

- **See:**
  - Two entries: the downstream app ID and Graph (`00000003-0000-0000-c000-000000000000`).
  - Every `types` value is `Scope` (delegated). No `Role` (application). Check in your tenant: field names from the Microsoft Graph application schema.

**3. Store the credential and the Entra backend**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" create secret generic entra-obo-client-secret \
  --from-literal=client_secret="$MIDTIER_CLIENT_SECRET"
# Certificate instead:
# kubectl --context "$KCTX" -n "$GATEWAY_NS" create secret tls entra-obo-cert --cert=entra-obo.crt --key=entra-obo.key

envsubst < manifests/06-entra-login-backend.yaml | kubectl --context "$KCTX" apply -f -
```

- **See:**
  - `secret/entra-obo-client-secret created` in the gateway namespace. The secret must be in the policy's namespace.
  - `agentgatewaybackend.agentgateway.dev/entra-login created`.

**4. Deploy the token inspector and its two routes**

- One small MCP server, two backends: `/obo/mcp` (downstream API) and `/graph/mcp` (Graph).
- Tools: `whoami` decodes the token the server received; `graph_me` and `onedrive_root` call Graph with it.
- **Run:**

```bash
envsubst < manifests/06-token-inspector.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$TOOLS_NS" rollout status deploy/token-inspector
envsubst < manifests/06-obo-routes.yaml | kubectl --context "$KCTX" apply -f -
envsubst < manifests/06-obo-jwt.yaml    | kubectl --context "$KCTX" apply -f -
```

- **See:**
  - `deployment "token-inspector" successfully rolled out`.
  - The JWT policy has `preserveToken: true`. Without it the gateway strips the token after validation, and the OBO preset has nothing to exchange.

**5. Baseline: no exchange yet**

- **Run:**

```bash
. manifests/05-mcp-helpers.sh
WHOAMI=$(mcp_tools "$DEV_TOKEN" /obo/mcp | grep whoami); echo "$WHOAMI"
mcp_call "$DEV_TOKEN" /obo/mcp "$WHOAMI" | jq -r '.result.content[0].text' | jq '{aud, scp, oid, azp, appid}'
```

- **See:**
  - The server received the user's own token: `aud` is the mid-tier app, not the downstream app.
  - This is token passthrough. The downstream would have to accept a token minted for someone else.

**6. Turn on Entra OBO**

- Preset fields: `tenantId` (GUID only), `scopes` (1 to 64), `clientAuth.clientId` (must equal the user token's `aud`), exactly one of `clientSecretRef` or `certificateKeyPairRef`, `backendRef` to `login.microsoftonline.com`.
- The preset does **not** validate the user token. It forwards whatever bearer it finds to Entra. Keep `jwtAuthentication` (step 4) on the route.
- **Run:**

```bash
envsubst < manifests/06-obo-policies.yaml | kubectl --context "$KCTX" apply -f -
# Certificate instead of secret, for the downstream policy:
# envsubst < manifests/06-obo-policy-cert.yaml | kubectl --context "$KCTX" apply -f -
for p in obo-downstream obo-graph; do
  kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaypolicy $p \
    -o jsonpath="{.metadata.name}: {range .status.ancestors[0].conditions[*]}{.type}={.status} {end}{'\n'}"
done
```

- **See:**
  - Both policies `Accepted=True Attached=True`.
  - `Accepted=True` with reason `PartiallyValid` and a message such as `secret ... missing <key> value`: the secret is in the wrong namespace or has the wrong key.

**7. Call Graph as the user** _Entra tenant_

- **Run:**

```bash
ME=$(mcp_tools "$DEV_TOKEN" /graph/mcp | grep graph_me)
DRIVE=$(mcp_tools "$DEV_TOKEN" /graph/mcp | grep onedrive_root)
mcp_call "$DEV_TOKEN" /graph/mcp "$ME"    | jq -r '.result.content[0].text' | jq '{displayName, userPrincipalName, id}'
mcp_call "$DEV_TOKEN" /graph/mcp "$DRIVE" | jq -r '.result.content[0].text' | jq '[.value[]?.name]'
```

- **See:**
  - Your own profile: `id` equals the `oid` in `$DEV_TOKEN`.
  - Names from your OneDrive root. An empty list is fine for a new account. A `Graph returned 403` means `Files.Read` is not consented.
  - Without the OBO policy the same calls return `Graph returned 401`: the user's original token is not valid for Graph.

## Check

- **Run:**

```bash
jwt() { jq -rR 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d' <<<"$1"; }
echo "user token:";      jwt "$DEV_TOKEN" | jq '{aud, oid, upn}'
echo "downstream got:";  mcp_call "$DEV_TOKEN" /obo/mcp "$WHOAMI" | jq -r '.result.content[0].text' \
  | jq '{iss, aud, oid, upn, scp, azp, appid, act}'
echo "no user token:";   curl -s -o /dev/null -w '%{http_code}\n' -X POST "$GW_URL/obo/mcp" \
  -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
az ad app show --id "$MIDTIER_CLIENT_ID" --query 'requiredResourceAccess[].resourceAccess[].type' -o tsv | sort -u
```

- **See:**
  - `downstream got`: `aud` is `$DOWNSTREAM_APP_ID` (v2) or `api://$DOWNSTREAM_APP_ID` (v1). Not the mid-tier app.
  - `oid` (and `upn`) equal the user token's: the downstream sees the user.
  - `scp` is `access_as_user`: a delegated token, not an app-only one.
  - `iss` is Entra (`login.microsoftonline.com` or `sts.windows.net`): Entra minted it, not the gateway.
  - `azp` (v2) or `appid` (v1) is the mid-tier app. No `act` claim: Entra OBO does not record the chain.
  - `no user token`: `401`. Without a user, the gateway gets nothing.
  - The permission types print only `Scope`. The gateway's credential can act only on behalf of a signed-in user.

## Roll back

```bash
for f in 06-obo-policies 06-obo-jwt 06-obo-routes 06-token-inspector 06-entra-login-backend; do
  envsubst < manifests/$f.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
done
kubectl --context "$KCTX" -n "$GATEWAY_NS" delete secret entra-obo-client-secret entra-obo-cert --ignore-not-found
```

## Notes

- **Two separate checks.** `jwtAuthentication` decides who may call. The preset only exchanges. Without the JWT policy, any client that reaches the route can make the proxy call Entra.
- **`preserveToken: true` is required.** The preset reads the subject token from the request header, which JWT authentication removes by default.
- **`clientId` must equal the incoming `aud`.** Otherwise Entra returns `invalid_grant`. Tokens minted for the kagent controller app (lab 04) have a different `aud`; see lab 04 Notes.
- **Graph tokens:** decode them for inspection only. Do not validate Graph tokens in your own services (check in your tenant).
- **One exchange per backend.** Each `EnterpriseAgentgatewayBackend` gets its own scopes. That is why this lab uses two backends on one server.
- **Token caching and lifetime** of exchanged tokens: _Unverified._ Not measured.
- **Public cloud only.** The preset targets the public Entra endpoint; sovereign clouds are not supported.
- **Deprecated field:** `backend.tokenExchange.entra` sends the exchange through the STS. Use `entTokenExchange.entra`, which the proxy runs without the STS and without elicitation.
- **Generic alternative:** `backend.auth.oauthTokenExchange` with `grantType: JwtBearer` and `additionalParams.requested_token_use`. _Unverified._ `actorToken` is rejected with `JwtBearer`.
- **Azure AI Foundry** (models as the signed-in user) has its own OBO page (below).
- **No `act` claim** means a downstream cannot tell which agent acted for the user. Lab 07 covers what that means.

## References

- Microsoft Entra ID (token exchange): https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra/
- MS Entra ID as an IdP: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/oauth/entra/
- Azure AI Foundry with Entra ID: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/idps/entra-foundry/
- JWT bearer grant (RFC 7523): https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/backend-authn/token-exchange/jwt-bearer/
- Set up JWT authentication: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/setup/
- Microsoft identity platform and OAuth 2.0 On-Behalf-Of flow: https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow
