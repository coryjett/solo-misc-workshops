# 04 · Sign in with Entra ID

The gateway and kagent accept Entra ID tokens, and what a user may do follows their Entra groups.

**Time:** 90 min · **Proves:** Gateway and kagent accept Entra tokens; access by group

## Goal

- The gateway validates Entra-issued access tokens (issuer, audience, signature).
- The gateway allows or denies by Entra group object ID or app role, in CEL.
- kagent signs users in through Entra and grants access by group with `EnterpriseKagentRBACPolicy`.
- Success: one route returns **401** without a token, **403** for a user outside the allowed groups, **200** for a user inside them.

## Before you start

- Parts 01 and 02 done: Enterprise agentgateway owns your Gateway; kagent Enterprise is installed.
- A test tenant with the app registrations, groups and consent listed under **What your Entra tenant needs** below.
- Two test users: one in the developer group, one only in the user group.
- `az` CLI signed in to the test tenant (`az login --tenant "$TENANT_ID" --allow-no-subscriptions`), for the tokens in step 3.
- After part 03: step 4 changes the `kagent` Helm release. Put those values in its values file in Git instead (see the README).
- `source env.sh`. Fill in its Entra section with the IDs from your tenant. This part uses `GATEWAY_NS`, `GW_URL`, `KAGENT_UI_URL`, `KAGENT_CLIENT_SECRET`, `CLI_CLIENT_ID`, and the derived `ENTRA_ISSUER` and `KAGENT_AUDIENCE`. Re-run `source env.sh` after each change.
- No other new variables. `DEV_TOKEN` and `USER_TOKEN` (step 3) live in your shell only; later parts reuse them.

```bash
echo "issuer=$ENTRA_ISSUER kagent-audience=$KAGENT_AUDIENCE gateway-ns=$GATEWAY_NS url=$GW_URL"
curl -s "${ENTRA_ISSUER%/}/.well-known/openid-configuration" | jq -r '.issuer, .jwks_uri'
```

- The discovery document prints your tenant's issuer and `https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys`.
- For v1, the discovery document lives under `https://login.microsoftonline.com/<tenant>/.well-known/openid-configuration`, not under `sts.windows.net` (check in your tenant).

### Entra app registrations used across parts 04 to 07

| App registration | Kind | Used for | Variable |
|---|---|---|---|
| Gateway API | Web API, no redirect URI | Token audience at the gateway; mid-tier client for OBO in part 06 | `API_CLIENT_ID` |
| kagent controller | Confidential client, exposes scope `kagent` | Audience of tokens the kagent API accepts | `KAGENT_CLIENT_ID` |
| kagent UI | Public client, **Single-page application** platform | Browser sign-in, redirect `${KAGENT_UI_URL}/callback` | `KAGENT_UI_CLIENT_ID` |
| CLI (optional) | Public client, public client flows on | Device code tokens for tests; `kagent auth login` | `CLI_CLIENT_ID` |
| MCP clients (part 05) | Public client, **Mobile and desktop** platform | Claude Code and VS Code sign-in | `MCP_CLIENT_ID` |
| Downstream API (part 06) | Web API, scope `access_as_user` | OBO target | `DOWNSTREAM_APP_ID` |

### What your Entra tenant needs

- **Gateway API app:** single tenant, no redirect URI; its client ID in `API_CLIENT_ID`.
  - Application ID URI `api://<client-id>`.
  - Delegated scope `access_as_user`, consent by admins and users.
  - The Azure CLI (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`) is an authorized client application of `access_as_user`, so `az` can get tokens for this API.
  - Access token version matches `TOKEN_VERSION`: `2` for v2; `null` or `1` for v1.
  - App role `Gateway.Admin` (member types users and groups), assigned to your admin users or group.
  - Groups claim in the access token, as group object IDs (security groups).
  - To avoid group overage, the claim is limited to groups assigned to the application, and the three POC groups are assigned (check in your tenant: this may need Entra ID P1).
- **Groups:** three security groups (admin, developer, user); their object IDs in `ADMIN_GROUP_OBJECT_ID`, `DEV_GROUP_OBJECT_ID` and `USER_GROUP_OBJECT_ID`.
- **kagent controller app:** single tenant, no redirect URI; its client ID in `KAGENT_CLIENT_ID`.
  - A client secret; its value in `KAGENT_CLIENT_SECRET`.
  - Application ID URI `api://<client-id>`, scope `kagent`.
  - Same access token version and groups claim as the gateway API app.
  - The Azure CLI is an authorized client application of the `kagent` scope too, for the kagent-audience tokens in part 08.
- **kagent UI app:** **Single-page application** platform; its client ID in `KAGENT_UI_CLIENT_ID`.
  - SPA redirect URIs `${KAGENT_UI_URL}/callback` (with your base path before `/callback` if the UI is served under one) and `${KAGENT_UI_URL}` (sign-out).
  - Delegated permission on the controller app's `kagent` scope, with admin consent granted. Without consent, sign-in fails with `AADSTS65001`.
  - Groups claim, same as the controller app.
- **CLI app (optional):** public client flows allowed; its client ID in `CLI_CLIENT_ID`.
  - Delegated permissions `access_as_user` on the gateway API app and `kagent` on the controller app, with admin consent granted.
- `TENANT_ID` is the tenant GUID, not a domain.
- Set these up with your Entra administrator; see References.

## Steps

**1. Create the JWKS backend and a test route**

- **Run:**

```bash
envsubst < manifests/04-entra-jwks-backend.yaml | kubectl --context "$KCTX" apply -f -
envsubst < manifests/04-entra-check-route.yaml  | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$GATEWAY_NS" rollout status deploy/entra-check
curl -s -o /dev/null -w '%{http_code}\n' "$GW_URL/entra-check"
```

- **See:**
  - `agentgatewaybackend.agentgateway.dev/entra-jwks created`.
  - The curl prints `200`: the route works before any auth is added.

**2. Require an Entra token on the Gateway, and a group on the test route**

- `entra-jwt` targets the whole Gateway: every route now needs a valid Entra token. Part 08 uses this policy by name.
- If other routes on this Gateway must stay open during the POC, edit `targetRefs` in `04-entra-jwt-policy.yaml` to list only the HTTPRoutes you choose.
- A route policy that sets its own `jwtAuthentication` (parts 05 and 06) replaces this one on that route.
- The docs-tested form fetches keys through the `entra-jwks` backend (`backendRef` + `jwksPath`).
- `04-entra-jwt-policy-url-form.yaml` uses `jwks.remote.url` instead. Valid in the v2026.11.1 API. _Unverified_ against Entra.
- `entra-check-authz` adds the group rule on the test route only.
- **Run:**

```bash
envsubst < manifests/04-entra-jwt-policy.yaml   | kubectl --context "$KCTX" apply -f -
envsubst < manifests/04-entra-check-authz.yaml  | kubectl --context "$KCTX" apply -f -
for p in entra-jwt entra-check-authz; do
  kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaypolicy $p \
    -o jsonpath="{.metadata.name}: {range .status.ancestors[0].conditions[*]}{.type}={.status} {end}{'\n'}"
done
```

- **See:**
  - Both policies `Accepted=True Attached=True`.

Issuer and audience by token version:

| Token version | Set by | `iss` claim | `aud` claim | JWKS path |
|---|---|---|---|---|
| v1 | manifest version `null` or `1` (the default) | `https://sts.windows.net/<tenant>/` (trailing slash) | `api://<client-id>` | `/<tenant>/discovery/v2.0/keys` |
| v2 | manifest version `2` | `https://login.microsoftonline.com/<tenant>/v2.0` | `<client-id>` (bare GUID) | `/<tenant>/discovery/v2.0/keys` |

- A mismatch between the policy `issuer` and the token `iss` fails with `Error(InvalidIssuer)`.
- The Solo Entra IdP page says `aud` is `api://<client-id>`. That is true for v1 tokens only.

**3. Get tokens for two users** _Entra tenant_

- `AZURE_CONFIG_DIR` keeps two `az` sign-ins apart (standard Azure CLI behavior; check in your tenant).
- **Run:**

```bash
AZURE_CONFIG_DIR=$HOME/.azure-poc-dev  az login --tenant "$TENANT_ID" --allow-no-subscriptions \
  --scope "api://${API_CLIENT_ID}/access_as_user"      # sign in as the developer test user
AZURE_CONFIG_DIR=$HOME/.azure-poc-user az login --tenant "$TENANT_ID" --allow-no-subscriptions \
  --scope "api://${API_CLIENT_ID}/access_as_user"      # sign in as the user-group test user

export DEV_TOKEN=$(AZURE_CONFIG_DIR=$HOME/.azure-poc-dev az account get-access-token \
  --tenant "$TENANT_ID" --resource "api://${API_CLIENT_ID}" --query accessToken -o tsv)
export USER_TOKEN=$(AZURE_CONFIG_DIR=$HOME/.azure-poc-user az account get-access-token \
  --tenant "$TENANT_ID" --resource "api://${API_CLIENT_ID}" --query accessToken -o tsv)

jwt() { jq -rR 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d' <<<"$1"; }   # decode the payload
jwt "$DEV_TOKEN" | jq '{iss, aud, ver, oid, upn, preferred_username, azp, appid, groups, roles}'
```

- Alternative without `az`: device code with the optional CLI client (Microsoft device code flow; check in your tenant).

```bash
DC=$(curl -s "https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/devicecode" \
  -d client_id="$CLI_CLIENT_ID" -d scope="api://${API_CLIENT_ID}/access_as_user")
jq -r .message <<<"$DC"          # open the URL, enter the code, sign in
read -r -p "Press Enter after signing in"
export DEV_TOKEN=$(curl -s "https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token" \
  -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
  -d client_id="$CLI_CLIENT_ID" -d device_code="$(jq -r .device_code <<<"$DC")" | jq -r .access_token)
```

- **See:**
  - `iss` equals `$ENTRA_ISSUER`; `aud` is `$API_CLIENT_ID` (v2) or `api://$API_CLIENT_ID` (v1).
  - `groups` is a list of GUIDs. The developer token contains `$DEV_GROUP_OBJECT_ID`.
  - No `groups` but `_claim_names` present means group overage. Fix: groups assigned to the application, or app roles (see **What your Entra tenant needs**).
  - Tokens for the kagent API audience (used in part 08): same commands with `--resource "api://${KAGENT_CLIENT_ID}"`. This needs the Azure CLI authorized for the `kagent` scope (see **What your Entra tenant needs**).

**4. Sign kagent in through Entra**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$KAGENT_NS" create secret generic kagent-oidc-secret \
  --from-literal=clientSecret="$KAGENT_CLIENT_SECRET"

helm upgrade "$KAGENT_RELEASE" oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise \
  --kube-context "$KCTX" -n "$KAGENT_NS" --version "$KAGENT_ENT_VERSION" --reuse-values \
  -f <(envsubst < manifests/04-kagent-entra-values.yaml)

kubectl --context "$KCTX" -n "$KAGENT_NS" get pods -l app.kubernetes.io/component=controller \
  -o jsonpath='{.items[*].spec.containers[*].name}{"\n"}'
```

- **See:**
  - The bundled identity provider container is gone from the controller pod (part 02 step 13 listed three containers; expect `controller` and the sidecar).
  - Opening `$KAGENT_UI_URL` redirects to the Microsoft sign-in page.
  - After sign-in, `/profile` in the UI shows your Entra issuer and user.

**5. Grant kagent access by group**

- **Warning:** the first `EnterpriseKagentRBACPolicy` ends default open access for **all** users, admins included. Apply the admin policy first.
- A policy that fails validation still counts as a policy.
- **Run:**

```bash
envsubst < manifests/04-kagent-rbac.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" get enterprisekagentrbacpolicies -A \
  -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,ACCEPTED:.status.conditions[?(@.type=="Accepted")].status,REASON:.status.conditions[?(@.type=="Accepted")].reason'
```

- **See:**
  - Three policies, all `ACCEPTED True`.
  - An admin-group user sees everything in the UI.
  - A user-group user sees agents and can chat, but cannot create or edit agents.

## Check

- **Run:**

```bash
curl -s -o /dev/null -w 'no token:   %{http_code}\n' "$GW_URL/entra-check"
curl -s -o /dev/null -w 'user group: %{http_code}\n' -H "Authorization: Bearer $USER_TOKEN" "$GW_URL/entra-check"
curl -s -o /dev/null -w 'dev group:  %{http_code}\n' -H "Authorization: Bearer $DEV_TOKEN"  "$GW_URL/entra-check"
curl -s -H "Authorization: Bearer $DEV_TOKEN" "$GW_URL/entra-check" | jq '.headers.authorization // "token removed"'
```

- **See:**
  - `no token: 401`, `user group: 403`, `dev group: 200`.
  - The echo shows `token removed`: by default the gateway strips the token after validation.
  - Other routes on the Gateway now answer `401` without a token, unless you narrowed `targetRefs`.
  - kagent: admin, developer and user test accounts each see what their policy grants.

## Roll back

```bash
kubectl --context "$KCTX" delete -f <(envsubst < manifests/04-kagent-rbac.yaml)   # default open access returns with the last policy
helm rollback "$KAGENT_RELEASE" --kube-context "$KCTX" -n "$KAGENT_NS"                       # previous sign-in settings
kubectl --context "$KCTX" -n "$KAGENT_NS" delete secret kagent-oidc-secret
kubectl --context "$KCTX" -n "$GATEWAY_NS" delete enterpriseagentgatewaypolicy entra-check-authz entra-jwt   # entra-jwt: only if no later part needs it
kubectl --context "$KCTX" delete -f <(envsubst < manifests/04-entra-check-route.yaml)
# Keep the entra-jwks backend if parts 05 and 06 follow.
```

## Notes

- **preserveToken for part 06:** the gateway removes the validated token by default. The Entra on-behalf-of preset reads the user token from the request, so part 06 sets `preserveToken: true`.
- **Key users on `oid`, not `sub`.** In Entra, `sub` is pairwise per app; `oid` is the same user across apps (check in your tenant). kagent keeps `userClaim: sub`, as its docs require.
- **Groups are object IDs (GUIDs), not names.** Display names in the claim need extra Entra configuration and licensing (check in your tenant).
- **Group overage:** above a limit (about 200 groups in a JWT, check in your tenant), Entra drops `groups` and adds `_claim_names` / `_claim_sources`. Neither the gateway nor kagent follows that reference. Use groups assigned to the application, or app roles (`roles` claim).
- **App roles vs groups:** app roles survive group renames and never overflow. CEL: `has(jwt.roles) && 'Gateway.Admin' in jwt.roles`.
- **Daemon tokens:** client-credentials tokens for your API pass signature, issuer and audience checks. The group or role rule is what keeps them out.
- **Calling client:** `azp` (v2) or `appid` (v1) names the client app that got the token (check in your tenant).
- **Graph tokens:** do not validate tokens minted for Microsoft Graph at the gateway. Validate tokens minted for your own API (check in your tenant).
- **kagent and the gateway see different audiences.** UI tokens carry `aud` = the kagent controller app. If part 08 forwards those tokens to the gateway, add `${KAGENT_CLIENT_ID}` (and `api://${KAGENT_CLIENT_ID}`) to the gateway `audiences`. Simpler option, _Unverified:_ use one app registration for both (`KAGENT_CLIENT_ID=$API_CLIENT_ID`), so one audience works everywhere and the same token can feed OBO in part 06.
- **kagent v1 tokens:** set the v1 issuer with the trailing slash and audience `api://<client-id>`; v1 tokens carry `upn`, not `preferred_username`.
- **The kagent Entra page is marked "being verified"** in the kagent docs. Values here follow that page and the 2026.11.2 chart.
- **Do not use `email`** for kagent users or display names. Entra adds it to access tokens only as an optional claim.

## References

- MS Entra ID as an IdP: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/oauth/entra/
- Set up JWT authentication: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/setup/
- JWT authorization: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/authorization/jwt/
- CEL expressions: https://docs.solo.io/agentgateway/kubernetes/2026.11.1/reference/cel/
- Set up Microsoft Entra ID (kagent): https://docs.solo.io/kagent/latest/security/idp/entra/
- Set up an identity provider (kagent): https://docs.solo.io/kagent/latest/security/idp/
- Control access to resources (kagent): https://docs.solo.io/kagent/latest/security/policies/
- Microsoft identity platform access tokens: https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens
- Register an application in Microsoft Entra ID: https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app
- Configure an application to expose a web API: https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-expose-web-apis
- Configure a client application to access a web API: https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-access-web-apis
