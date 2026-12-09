# 10 · One front door: A2A through the gateway

A web front end reaches every agent through agentgateway over A2A: kagent agents and a non-kagent agent, with access decided per agent by Entra group.

**Type:** Do · **Time:** 60 min · **Proves:** A web front end reaches agents through the gateway, runtime-independent

## Goal

- One base URL for every agent: `${GW_URL}`.
- kagent agents are routed to the controller's A2A endpoint; their cards advertise the gateway, not the cluster.
- The gateway checks the Entra token and the user's groups per agent route, then passes the token on.
- A non-kagent A2A agent sits behind another route and answers the same front-end call.
- The front end shows only the agents a user may reach; a forbidden call stops at the gateway with `403`.

## Before you start

- Lab 08 done (`gw-assistant` Ready, gateway accepts kagent tokens) and lab 09 done (`deep-research` Ready).
- Lab 04's kagent RBAC lets the dev and user groups view agents and use sessions. The controller still applies it behind the gateway.
- Front-door tokens: lab 04's `DEV_TOKEN` (dev group) and `USER_TOKEN` (user group only), audience `${API_CLIENT_ID}`. Refresh them if older than an hour (lab 04 step 3).
- Lab 04's `entra-jwks` backend exists. `KAGENT_DEV_TOKEN` from lab 08 is in your shell (step 1).
- After lab 03: steps 1 and 2 change the `kagent` Helm release. Put those values in its values file in Git instead (see the README).
- `source env.sh`. This lab uses `GATEWAY_NS`, `GATEWAY_NAME`, `GW_URL`, `ENTRA_ISSUER`, `KAGENT_AUDIENCE` and `KAGENT_RELEASE` from it.
- The front end itself is played by `curl` here. Each function below is the HTTP call your web app makes.
- Step 9 (fallback only) also needs `FRONTEND_CLIENT_ID`: the client ID of your front end's app registration.
- New variables in this lab:

```bash
export KAGENT_PUBLIC_PREFIX="/kagent"                        # path prefix for kagent agents on the gateway
export A2A_DEMO_NS="a2a-demo"                                # namespace for the non-kagent agent
export ECHO_IMAGE="python:3.12-slim"                         # pin by digest in your registry mirror
export FRONTEND_ORIGIN="https://agents-ui.example.internal"   # origin of your web front end (CORS)
```

## Steps

**1. Make kagent's cards advertise the gateway**

- **Run:**

```bash
helm --kube-context "$KCTX" -n "$KAGENT_NS" upgrade "$KAGENT_RELEASE" \
  oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise \
  --version "$KAGENT_ENT_VERSION" --reuse-values \
  --set config.gateway.publicUrl="${GW_URL}${KAGENT_PUBLIC_PREFIX}" --wait
```

- **Run:** (Terminal 2: `kubectl --context "$KCTX" -n "$KAGENT_NS" port-forward svc/${KAGENT_RELEASE}-controller 8083:8083`)

```bash
curl -sS "http://localhost:8083/agents/${KAGENT_NS}/gw-assistant/.well-known/agent-card.json" \
  -H "Authorization: Bearer ${KAGENT_DEV_TOKEN}" | jq '.supportedInterfaces'
```

- **See:** The `JSONRPC` interface URL is `${GW_URL}/kagent/agents/<ns>/gw-assistant`. Clients that follow the card stay on the gateway.
- The default is the controller's cluster address, which a browser cannot reach.

**2. Let kagent accept the front-door token (option A)**

- **Run:**

```bash
helm --kube-context "$KCTX" -n "$KAGENT_NS" upgrade "$KAGENT_RELEASE" \
  oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise \
  --version "$KAGENT_ENT_VERSION" --reuse-values \
  --set-json "enterprise.oidc.allowedAudiences=[\"${KAGENT_AUDIENCE}\",\"${API_CLIENT_ID}\",\"api://${API_CLIENT_ID}\"]" --wait
helm --kube-context "$KCTX" -n "$KAGENT_NS" get values "$KAGENT_RELEASE" -o json | jq '.enterprise.oidc.allowedAudiences'
```

- **See:** The kagent audience plus both forms of the gateway API audience (v2 bare ID, v1 `api://`).
- The gateway validates the token and passes it on unchanged (`preserveToken`). The controller then validates the same token itself.
- Enterprise kagent ignores trusted-proxy headers, so the token must satisfy both: issuer and audience.
- _Unverified:_ this combination. Step 9 is the fallback if the controller refuses it.

**3. Route the kagent agents**

- **Run:**

```bash
envsubst < manifests/10-10-kagent-a2a-routes.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$GATEWAY_NS" get httproute a2a-kagent-gw-assistant a2a-kagent-deep-research \
  -o jsonpath='{range .items[*]}{.metadata.name}: {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}{"\n"}{end}'
```

- **See:** Both routes `ResolvedRefs: True`. The ReferenceGrant lets them reach the controller Service.
- One route per agent: `${KAGENT_PUBLIC_PREFIX}/agents/<ns>/<name>`, prefix rewritten to `/agents/<ns>/<name>` on `:8083`.
- `timeouts.request: 0s` and no buffering policy on the route, so streamed replies pass through as they arrive.
- `gw-assistant`: user, dev and admin groups. `deep-research`: dev and admin groups only.
- These routes carry their own `jwtAuthentication` (with `preserveToken`), which replaces lab 04's `entra-jwt` on them.

**4. Add a non-kagent agent behind another route**

- **Run:**

```bash
envsubst < manifests/10-20-echo-a2a-agent.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$A2A_DEMO_NS" rollout status deploy/echo-a2a --timeout=120s
```

- **See:** `deployment "echo-a2a" successfully rolled out`.
- A plain A2A v1 JSON-RPC agent: no kagent, no Substrate. Its route `/a2a/echo` has the same JWT check and its own group rule.

**5. The front end lists the agents a user may reach**

- **Run:**

```bash
AGENTS="kagent/agents/${KAGENT_NS}/gw-assistant kagent/agents/${KAGENT_NS}/deep-research a2a/echo"
fd_list() {  # fd_list <token>: fetch every card in the catalog, keep the ones the gateway lets through
  for p in $AGENTS; do
    code="$(curl -sS -o /tmp/card.json -w '%{http_code}' "${GW_URL}/${p}/.well-known/agent-card.json" -H "Authorization: Bearer $1")"
    if [ "$code" = 200 ]; then
      jq -r --arg p "$p" '"\($p)  \(.name)  \(.supportedInterfaces[] | select(.protocolBinding == "JSONRPC") | .url)"' /tmp/card.json
    else echo "$p  hidden ($code)"; fi
  done
}
echo "== dev";  fd_list "$DEV_TOKEN"
echo "== user"; fd_list "$USER_TOKEN"
```

- **See:**
  - Dev: all three, each with its JSON-RPC URL.
  - User: `gw-assistant` and `echo`; `deep-research hidden (403)`.
- Every JSON-RPC URL starts with `${GW_URL}`. The front end never learns a cluster address.

**6. Same call, two runtimes**

- **Run:**

```bash
fd_send() {  # fd_send <token> <jsonrpc url> <text> [contextId]
  curl -sS -X POST "$2" -H "Authorization: Bearer $1" -H 'A2A-Version: 1.0' -H 'Content-Type: application/json' \
    -d "$(jq -n --arg t "$3" --arg id "$(uuidgen)" --arg ctx "${4:-}" \
      '{jsonrpc:"2.0",id:"1",method:"SendMessage",params:{message:({messageId:$id,role:"ROLE_USER",parts:[{text:$t}]}
        + (if $ctx == "" then {} else {contextId:$ctx} end))}}')" \
  | jq -r '(.error // empty | "error \(.code): \(.message)"), (.result.task | .status.state, .contextId, (.artifacts[-1].parts[0].text // ""))'
}
fd_send "$DEV_TOKEN" "${GW_URL}${KAGENT_PUBLIC_PREFIX}/agents/${KAGENT_NS}/gw-assistant" "Say hello in five words."
fd_send "$DEV_TOKEN" "${GW_URL}/a2a/echo" "Say hello in five words."
```

- **See:** Both return `TASK_STATE_COMPLETED`, a `contextId`, and a reply. The echo reply names the dev user.
- Same request body, same headers, same parsing. The front end does not know which runtime answered.
- For kagent, `contextId` is the Session ID. Send it back to continue the conversation.

**7. Stream a reply through the gateway**

- **Run:**

```bash
curl -sSN -X POST "${GW_URL}${KAGENT_PUBLIC_PREFIX}/agents/${KAGENT_NS}/gw-assistant" \
  -H "Authorization: Bearer ${DEV_TOKEN}" -H 'A2A-Version: 1.0' -H 'Content-Type: application/json' \
  -d "$(jq -n --arg id "$(uuidgen)" '{jsonrpc:"2.0",id:"1",method:"SendStreamingMessage",params:{message:{messageId:$id,role:"ROLE_USER",parts:[{text:"Count from 1 to 10, one number per line."}]}}}')" \
  | while IFS= read -r line; do [ -n "$line" ] && echo "$(date +%T) ${line:0:110}"; done
```

- **See:** `data:` events arriving over several seconds: `TASK_STATE_SUBMITTED`, `TASK_STATE_WORKING`, then artifact chunks.
- If every line has the same timestamp, something between the client and the controller buffers the response (a load balancer, or a gateway policy that reads the body).

**8. A forbidden agent stops at the gateway**

- **Run:**

```bash
curl -sS -o /dev/null -w '%{http_code}\n' -X POST "${GW_URL}${KAGENT_PUBLIC_PREFIX}/agents/${KAGENT_NS}/deep-research" \
  -H "Authorization: Bearer ${USER_TOKEN}" -H 'A2A-Version: 1.0' -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"1","method":"SendMessage","params":{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hi"}]}}}'
fd_send "$DEV_TOKEN" "${GW_URL}${KAGENT_PUBLIC_PREFIX}/agents/${KAGENT_NS}/deep-research" "Say hello in five words."
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs "deploy/${GATEWAY_NAME}" --since=5m \
  | grep 'deep-research' | grep -oE 'user="[^"]*"|http.status=[0-9]+' | paste - - | tail -3
```

- **See:**
  - `403` for the user-group user.
  - `TASK_STATE_COMPLETED` for the dev user.
  - The log: the user-group call at `403`, the dev call at `200`. The `403` was decided at the gateway; kagent never received it.

**9. Fallback: if kagent refuses the front-door token**

- **Run:** (only if steps 5 to 8 show `401` on the kagent routes while `echo` works)

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs "deploy/${GATEWAY_NAME}" --since=5m | grep 'gw-assistant' | tail -3
kubectl --context "$KCTX" -n "$KAGENT_NS" logs "deploy/${KAGENT_RELEASE}-controller" --since=5m | grep -iE 'audience|issuer|unauth' | tail -5
```

- **See:** Whether the `401` came from upstream (the controller) or from the gateway's JWT check.
- Option B: the front end asks Entra for the **kagent API scope** (the one the kagent UI uses) instead of the gateway API scope.
  - The token's `aud` is then `${KAGENT_AUDIENCE}`, which kagent already accepts.
  - Add `${KAGENT_AUDIENCE}` to the route's audiences in `manifests/10-10-kagent-a2a-routes.yaml`, and require the front end's client (`jwt.azp`) as its comment shows. Set `FRONTEND_CLIENT_ID` to the front end's app registration.
  - The `/a2a/echo` route already lists that audience; the two kagent routes need the change above.
  - Get them as lab 08 does (`--resource "api://${KAGENT_CLIENT_ID}"`), put them in `DEV_TOKEN` and `USER_TOKEN`, and re-run steps 5 to 8.
- Option B sends a kagent-audience token to the non-kagent agent too. If that is not acceptable, give the front end two tokens and pick by route prefix.

## Check

- The front end lists only the agents the user may reach: the user-group user sees two, the dev user sees three (step 5).
- A call to a forbidden agent gets `403` at the gateway (step 8).
- The same front-end call works against a kagent agent and a non-kagent agent (step 6).
- Streaming replies arrive incrementally through the gateway (step 7).

## Roll back

- **Run:**

```bash
envsubst < manifests/10-20-echo-a2a-agent.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
envsubst < manifests/10-10-kagent-a2a-routes.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
helm --kube-context "$KCTX" -n "$KAGENT_NS" history "$KAGENT_RELEASE"
```

- **See:** The routes, policies and the `a2a-demo` namespace gone.
- `helm --kube-context "$KCTX" -n "$KAGENT_NS" rollback "$KAGENT_RELEASE" <revision>`, with the revision from before step 1, restores `config.gateway.publicUrl` and `allowedAudiences`.

## Notes

- **kagent's A2A endpoint is the controller.** Port `8083`: card at `GET /agents/{ns}/{name}/.well-known/agent-card.json`, calls at `POST /agents/{ns}/{name}` (JSON-RPC). gRPC is also served there, with the agent in the `tenant` field.
- **`A2A-Version: 1.0` is required.** Without it the controller answers `this version is not supported`. A2A client libraries set it.
- **v1 method names.** `SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`. Older clients used `message/send` and similar; a v0.3 client does not work against kagent 1.x.
- **No deployment-wide card.** kagent serves one card per Agent, so the front end keeps a catalog of agent paths (here `AGENTS`). Generate it from your agent registry or from `kubectl get agents`.
- **The card has no skills.** kagent builds it from the AgentTemplate name and description.
- **Strip the prefix.** `publicUrl` keeps its path prefix in card URLs; the route must remove it before the controller.
- **`publicUrl` has a second use.** It is the push-notification issuer when `ui.externalUrl` is not set.
- **Two checks, two places.** The gateway decides who may reach which agent (groups, per route). The controller still applies kagent RBAC and Session ownership. A user needs both.
- **End to end.** _Unverified:_ Entra JWT on a gateway route to `:8083` with `preserveToken`, kagent accepting the gateway API audience (step 2), and the CORS policy. The A2A routes and group policies follow a pattern proven on v2026.11.1 with plain A2A agents.
- **CORS and preflight.** Browsers send `OPTIONS` without a token. If the JWT check rejects preflights, test whether the CORS policy answers them first, and record the result.
- **The echo agent is a stand-in.** It is a short standard-library script written for this lab, with no streaming. Swap in any A2A v1 JSON-RPC agent you already run.

## References

- [Call an agent over A2A](https://docs.solo.io/kagent/latest/examples/a2a-agents/)
- [A2A metadata reference](https://docs.solo.io/kagent/latest/reference/a2a-metadata/)
- [Helm reference: kagent-enterprise](https://docs.solo.io/kagent/latest/reference/helm/kagent-enterprise/)
- [Entra ID for kagent](https://docs.solo.io/kagent/latest/security/idp/entra/)
- [Control access to resources](https://docs.solo.io/kagent/latest/security/policies/)
- [A2A with agentgateway](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/agent/a2a/)
- [JWT authorization](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/authorization/jwt/)
- [Set up JWT authentication](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/jwt/setup/)
- [Entra ID with agentgateway](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/oauth/entra/)
- [CORS](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/cors/)
- A2A protocol specification (a2a-protocol.org)
