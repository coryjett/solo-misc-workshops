# 08 · kagent agents use the gateway for models and tools

Point every kagent agent at agentgateway for its model and its MCP tools, as the signed-in user, and close the paths around it.

**Time:** 75 min · **Proves:** No model or tool access that bypasses the gateway; per-user model access

## Goal

- Agents call models at the gateway's `/v1` and tools at the governed MCP endpoint from part 05.
- Calls carry the signed-in user's Entra token, so the gateway's group rules, logs and budgets apply to agents too.
- The token never enters the agent sandbox: the Agent Substrate egress gateway swaps it in.
- Nothing else is reachable: Substrate egress is default-deny, and admission rules stop new direct paths.
- Model access differs by user group, enforced at the gateway.
- Optional experiment: model access by agent identity (Actor JWT) instead of user identity.

## Before you start

- Parts 01, 02, 04 and 05 done: Enterprise gateway, kagent on Substrate, Entra sign-in on both, governed MCP endpoint (`governed-mcp-signin` policy) and the Gateway-wide `entra-jwt` policy.
- Part 04's two test users: one in the dev group, one only in the user group.
- The Azure CLI added as a client application of the `kagent` scope on the kagent controller app (part 04, **What your Entra tenant needs**).
- An OpenAI API key for the gateway's model backends, in `OPENAI_API_KEY`. Any OpenAI-compatible provider works the same way.
- After part 03: steps 3 and 9 change the `kagent` and `substrate` Helm releases. Put those values in their values files in Git instead (see the README).
- `source env.sh`. This part uses `GATEWAY_NS`, `GW_URL`, `GW_INTERNAL_URL`, `ENTRA_ISSUER`, `KAGENT_AUDIENCE`, `KAGENT_RELEASE` and `OPENAI_API_KEY` from it.
- New variables in this part (add them to `env.sh`):

```bash
export MCP_PATH="/mcp"                             # governed MCP endpoint path from part 05
export GW_JWT_POLICY="entra-jwt"                   # part 04: Gateway-wide jwtAuthentication (models use it)
export MCP_JWT_POLICY="governed-mcp-signin"        # part 05: jwtAuthentication on the governed-mcp route
export STANDARD_MODEL_ID="gpt-4.1-mini"
export PREMIUM_MODEL_ID="gpt-4.1"
export FALLBACK_MODEL_ID="gpt-4.1-nano"
export GITOPS_SA="system:serviceaccount:argocd:argocd-application-controller"  # the only writer of EgressPolicy
export ACTOR_AUDIENCE="agentgateway-actors"        # step 10 experiment only
```

- Tokens for the kagent API audience (the token the kagent UI holds), same sign-ins as part 04 step 3. They expire after about an hour, so get them in your shell, not in `env.sh`. Parts 09 and 10 reuse them.

```bash
export KAGENT_DEV_TOKEN=$(AZURE_CONFIG_DIR=$HOME/.azure-poc-dev az account get-access-token \
  --tenant "$TENANT_ID" --resource "api://${KAGENT_CLIENT_ID}" --query accessToken -o tsv)
export KAGENT_USER_TOKEN=$(AZURE_CONFIG_DIR=$HOME/.azure-poc-user az account get-access-token \
  --tenant "$TENANT_ID" --resource "api://${KAGENT_CLIENT_ID}" --query accessToken -o tsv)
```

- The gateway's certificate on `GW_INTERNAL_URL` must chain to a CA in the Substrate egress proxy's system bundle. The proxy re-originates TLS and has no setting for a custom CA.

## Steps

**1. Confirm the starting point**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" get gateway "$GATEWAY_NAME"
for p in "$GW_JWT_POLICY" "$MCP_JWT_POLICY"; do
  echo "$p: $(kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaypolicy "$p" \
    -o jsonpath='{.spec.traffic.jwtAuthentication.providers[*].audiences}')"
done
jwt() { jq -rR 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d' <<<"$1"; }
jwt "$KAGENT_DEV_TOKEN" | jq '{iss, aud, groups}'
kubectl --context "$KCTX" -n "$KAGENT_NS" get harness kagent-default
helm --kube-context "$KCTX" -n "$KAGENT_NS" get values "$KAGENT_RELEASE" -o json | jq '.enterprise.oidc'
```

- **See:**
  - The Gateway is `Programmed`.
  - Both policies accept `${API_CLIENT_ID}` and `api://${API_CLIENT_ID}` (parts 04 and 05).
  - The kagent token's `aud` is `${KAGENT_AUDIENCE}` and it carries `groups`. This is the token kagent forwards.
  - `kagent-default` exists.
  - `allowedAudiences` lists the kagent audience. Kagent forwards a token with that audience.

**2. Accept kagent's tokens at the gateway**

- **Run:**

```bash
for p in "$GW_JWT_POLICY" "$MCP_JWT_POLICY"; do
  kubectl --context "$KCTX" -n "$GATEWAY_NS" patch enterpriseagentgatewaypolicy "$p" --type json \
    -p "[{\"op\":\"add\",\"path\":\"/spec/traffic/jwtAuthentication/providers/0/audiences/-\",\"value\":\"${KAGENT_AUDIENCE}\"}]"
  echo "$p: $(kubectl --context "$KCTX" -n "$GATEWAY_NS" get enterpriseagentgatewaypolicy "$p" \
    -o jsonpath='{.spec.traffic.jwtAuthentication.providers[0].audiences}')"
done
```

- **See:** `${KAGENT_AUDIENCE}` added on both: `entra-jwt` covers the model endpoint, `governed-mcp-signin` covers `/mcp`.
- A route policy with its own `jwtAuthentication` replaces `entra-jwt` on that route, so each one needs the audience.
- If an agent also calls a part 06 route, add the audience to that route's JWT policy (`06-obo-jwt.yaml`) too.
- An Entra access token has one `aud`. The token kagent forwards is the one the user signed in to kagent with.
- The kagent controller app registration must emit the `groups` claim, or the gateway's group rules never match.

**3. Turn on token propagation**

- **Run:**

```bash
helm --kube-context "$KCTX" -n "$KAGENT_NS" upgrade "$KAGENT_RELEASE" \
  oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise \
  --version "$KAGENT_ENT_VERSION" --reuse-values \
  --set controller.substrateClientCertificate.enabled=true \
  --set enterprise.tokenPropagation.enabled=true --wait
kubectl --context "$KCTX" -n "$KAGENT_NS" get service "${KAGENT_RELEASE}-credential-provider"
SUBV="$(helm --kube-context "$KCTX" -n ate-system list -f '^substrate$' -o json | jq -r '.[0].chart' | sed 's/^substrate-//')"
helm --kube-context "$KCTX" -n ate-system upgrade substrate \
  oci://us-docker.pkg.dev/solo-public/enterprise-substrate-helm/substrate --version "$SUBV" --reuse-values \
  --set-json "atenetEgress.extraCredentialProviders=[{\"name\":\"caller-token.kagent.dev\",\"address\":\"${KAGENT_RELEASE}-credential-provider.${KAGENT_NS}.svc:8086\"}]" \
  --wait
```

- **See:**
  - The `kagent-credential-provider` Service on port `8086`.
  - The `substrate` release upgraded with no error.
- The runtime now sends `Bearer kagent-credential-injected`. The egress gateway replaces it with the session owner's token.
- The chart refuses to render if `controller.env` sets `INSECURE_MODE=true`.

**4. Publish the models with access by group**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" create secret generic openai-key \
  --from-literal=Authorization="Bearer ${OPENAI_API_KEY}" --dry-run=client -o yaml \
  | kubectl --context "$KCTX" apply -f -
envsubst < manifests/08-10-gateway-models.yaml | kubectl --context "$KCTX" apply -f -
envsubst < manifests/08-15-access-log-identity.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$GATEWAY_NS" get agentgatewaymodels
```

- **See:** `standard`, `premium`, `fallback` and `auto`.
- `premium` allows only the dev and admin groups. The user group is refused.
- `auto` tries `standard` first, then `fallback`. `fallback` cannot be requested by name.
- Every access log line now carries `user`, `oid` and `mcp_tool`.

**5. Create the agents**

- **Run:**

```bash
envsubst < manifests/08-20-kagent-via-gateway.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$KAGENT_NS" wait agent/gw-assistant agent/gw-assistant-premium \
  --for=condition=Ready --timeout=300s
kubectl --context "$KCTX" -n "$KAGENT_NS" get agent gw-assistant \
  -o jsonpath='{range .status.conditions[*]}{.type}={.status} {end}{"\n"}'
```

- **See:**
  - Both agents `Ready`.
  - `EgressPoliciesApplied=True`. No extra egress was granted: kagent allows the origins that the agent's ModelConfig and RemoteMCPServer name.
- `gw-assistant` uses `via-gateway` (model `auto`) and `governed-tools`.
- `gw-assistant-premium` uses `via-gateway-premium` (model `premium`).

**6. Call the agent as the dev user**

- **Run:** (Terminal 2: `kubectl --context "$KCTX" -n "$KAGENT_NS" port-forward svc/${KAGENT_RELEASE}-controller 8083:8083`)

```bash
a2a_send() {  # a2a_send <token> <agent> <text>
  curl -sS -X POST "http://localhost:8083/agents/${KAGENT_NS}/$2" \
    -H "Authorization: Bearer $1" -H 'A2A-Version: 1.0' -H 'Content-Type: application/json' \
    -d "$(jq -n --arg t "$3" --arg id "$(uuidgen)" \
      '{jsonrpc:"2.0",id:"1",method:"SendMessage",params:{message:{messageId:$id,role:"ROLE_USER",parts:[{text:$t}]}}}')" \
  | jq -r '.result.task | .status.state, (.artifacts[0].parts[0].text // .status.message.parts[0].text // "")'
}
a2a_send "$KAGENT_DEV_TOKEN" gw-assistant "Which tools do you have? Then call one of them."
```

- **See:** `TASK_STATE_COMPLETED` and an answer that names tools from the governed endpoint.
- The dev user sees only the tools part 05 allows the dev group.

**7. Find the agent's calls in the gateway log**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs "deploy/${GATEWAY_NAME}" --since=5m \
  | grep -E 'protocol=(llm|mcp)' | grep -oE 'protocol=[a-z]+|user="[^"]*"|mcp_tool="[^"]*"|http.status=[0-9]+' \
  | paste - - - - | tail -6
```

- **See:**
  - `protocol=llm` lines with `user="<dev user>"` and `http.status=200`.
  - `protocol=mcp` lines with the same user and an `mcp_tool` name.
- The agent called the model and the tools as the person, through the gateway. The log line format is the v2026.11.1 default; adjust the grep if yours differs.

**8. Same request, model refused for one user**

- **Run:**

```bash
a2a_send "$KAGENT_DEV_TOKEN" gw-assistant-premium "Say hello in one word."
a2a_send "$KAGENT_USER_TOKEN" gw-assistant-premium "Say hello in one word."
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs "deploy/${GATEWAY_NAME}" --since=2m \
  | grep 'protocol=llm' | grep -oE 'user="[^"]*"|http.status=[0-9]+' | paste - - | tail -2
```

- **See:**
  - Dev user: `TASK_STATE_COMPLETED` and a one-word answer.
  - User-group user: `TASK_STATE_FAILED`, with a model error that mentions `403`.
  - The log: the dev user's call at `200`, the user-group user's at `403`.
- Same agent, same model setting. The gateway decided from the caller's groups.

**9. Lock the path**

- **Run:**

```bash
kubectl --context "$KCTX" get modelconfigs,remotemcpservers -A -o json | jq -r --arg gw "$GW_INTERNAL_URL/" '
  .items[] | [.kind, .metadata.namespace, .metadata.name, (.spec.openAI.baseUrl // .spec.url // ("provider " + (.spec.provider // "?")))]
  | select((.[3] | startswith($gw)) | not) | @tsv'
kubectl --context "$KCTX" get egresspolicies -A
kubectl --context "$KCTX" get agents -A -o json | jq -r '.items[] | select(.spec.egressPolicyRefs) | "\(.metadata.namespace)/\(.metadata.name): \([.spec.egressPolicyRefs[].name])"'
```

- **See:**
  - Every ModelConfig and RemoteMCPServer that does not point at the gateway. Expect `default-model-config` from the chart.
  - Every EgressPolicy and every Agent that selects one. Each is a path past the gateway.
- **Run:**

```bash
helm --kube-context "$KCTX" -n "$KAGENT_NS" upgrade "$KAGENT_RELEASE" \
  oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise \
  --version "$KAGENT_ENT_VERSION" --reuse-values \
  --set providers.openAI.model=auto \
  --set providers.openAI.config.baseUrl="${GW_INTERNAL_URL}/v1" \
  --set providers.openAI.config.apiFormat=chatCompletions --wait
envsubst < manifests/08-30-gateway-only-admission.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" label namespace "$KAGENT_NS" agent-egress=gateway-only --overwrite
```

- **See:**
  - The default ModelConfig now points at the gateway. Agents still on it fail at the gateway (it sends a static key, not a user token) until moved to `via-gateway`.
  - Three ValidatingAdmissionPolicies and their bindings.
- **Run:**

```bash
kubectl --context "$KCTX" -n "$KAGENT_NS" apply -f - <<'YAML'
apiVersion: api.kagent.dev/v1alpha3
kind: ModelConfig
metadata: { name: direct-openai }
spec:
  provider: OpenAI
  model: gpt-4.1-mini
  apiKeySecret: kagent-openai
  apiKeySecretKey: OPENAI_API_KEY
YAML
```

- **See:** `denied request: ... ModelConfig must use provider OpenAI with openAI.baseUrl on the gateway`.
- Agent Substrate already blocks any origin that no ModelConfig, RemoteMCPServer or EgressPolicy names. These rules stop someone from naming a new one.

**10. Experiment: model access by agent identity**

This step is a POC experiment. The parts marked _Unverified_ were not run by Solo.

- **Run:**

```bash
# Trust for the Substrate IdP: the ServiceDNS trust bundle (certificate compatibility mode shown).
kubectl --context "$KCTX" -n "$KAGENT_NS" get configmap ate-ca-servicedns-trust -o jsonpath='{.data.trust-bundle\.pem}' > /tmp/substrate-idp-ca.pem
kubectl --context "$KCTX" -n "$GATEWAY_NS" create configmap substrate-idp-ca --from-file=ca.crt=/tmp/substrate-idp-ca.pem \
  --dry-run=client -o yaml | kubectl --context "$KCTX" apply -f -
envsubst < manifests/08-40-actor-identity-experiment.yaml | kubectl --context "$KCTX" apply -f -
# Second JWT provider on the gateway: Actor tokens from Agent Substrate.
kubectl --context "$KCTX" -n "$GATEWAY_NS" patch enterpriseagentgatewaypolicy "$GW_JWT_POLICY" --type json -p "[{\"op\":\"add\",
  \"path\":\"/spec/traffic/jwtAuthentication/providers/-\",\"value\":{\"issuer\":\"https://idp.ate-system.svc\",
  \"audiences\":[\"${ACTOR_AUDIENCE}\"],\"jwks\":{\"remote\":{\"backendRef\":{\"group\":\"agentgateway.dev\",
  \"kind\":\"AgentgatewayBackend\",\"name\":\"substrate-idp\"},\"jwksPath\":\"/openid/v1/jwks\",\"cacheDuration\":\"5m\"}}}}]"
kubectl --context "$KCTX" -n "$KAGENT_NS" wait agent/gw-actor-test --for=condition=Ready --timeout=300s
a2a_send "$KAGENT_DEV_TOKEN" gw-actor-test "Say hello in one word."
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs "deploy/${GATEWAY_NAME}" --since=2m \
  | grep 'protocol=llm' | grep -oE 'actor_ns="[^"]*"|user="[^"]*"|http.status=[0-9]+' | paste - - - | tail -2
```

- **See:**
  - `TASK_STATE_COMPLETED`.
  - A log line with `actor_ns="<kagent namespace>"`, `user="anonymous"` and `http.status=200`. The model was reached as the agent, not as the person.
- `agent-only-model` admits only Actor tokens from `${KAGENT_NS}` that carry the audience `agent.<ns>.gw-actor-test` (_Unverified:_ audience matching in CEL).
- The gateway provider for the Substrate issuer validates `aud` against `${ACTOR_AUDIENCE}`; both actor ModelConfigs request it.
- The audience is chosen by whoever writes the ModelConfig. This per-agent check is only as strong as Kubernetes RBAC on ModelConfig in that namespace: only the platform team may create or edit ModelConfigs there. The kagent UI writes through the controller, so also grant `kagent:model-configs` at `manage` to the platform team only (EnterpriseKagentRBACPolicy).
- For the per-team variant, point the `gw-actor-test` template at `via-gateway-actor` and model `team-model`.
- Record which of these worked in the POC tracker. Do not build on the ones that did not.

## Check

- An agent's model calls and tool calls appear in the gateway log with the user's identity (step 7).
- A model not allowed for that user is refused at the gateway with `403`; the same agent works for an allowed user (step 8).
- No ModelConfig or RemoteMCPServer points around the gateway, and a new one is refused at admission (step 9).
- No Agent selects an EgressPolicy that was not reviewed in Git (step 9).

## Roll back

- **Run:**

```bash
kubectl --context "$KCTX" label namespace "$KAGENT_NS" agent-egress-
envsubst < manifests/08-30-gateway-only-admission.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
envsubst < manifests/08-40-actor-identity-experiment.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
envsubst < manifests/08-20-kagent-via-gateway.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
envsubst < manifests/08-15-access-log-identity.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
envsubst < manifests/08-10-gateway-models.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
kubectl --context "$KCTX" -n "$GATEWAY_NS" delete configmap substrate-idp-ca --ignore-not-found
helm --kube-context "$KCTX" -n "$KAGENT_NS" history "$KAGENT_RELEASE"
```

- **See:** This part's objects gone. Pick the revision from before this part and roll back to it to undo steps 3 and 9: `helm --kube-context "$KCTX" -n "$KAGENT_NS" rollback "$KAGENT_RELEASE" <revision>`.
- Undo steps 2 and 10 (added audiences and provider) by re-applying the part 04 and part 05 policies:
  `envsubst < manifests/04-entra-jwt-policy.yaml | kubectl --context "$KCTX" apply -f -` and the same for `manifests/05-mcp-signin.yaml`.
- Roll back the `substrate` release the same way to drop the credential provider.

## Notes

- **Passthrough is Go-only for MCP.** RemoteMCPServer `tokenPassthrough` works on the Go `kagent` runtime. The Python runtime fails at startup; Claude and Codex harnesses reject it.
- **Model passthrough is wider.** With token propagation on, Python OpenAI and Anthropic models and BYO images (part 09) also get the user token.
- **Discovery is off for passthrough servers.** The controller has no user token, so `kagent.dev/discovery: disabled` is required. The runtime lists tools on first use.
- **One MCP session per server per runtime.** The standalone SSE stream and session teardown carry the token of the user who opened the session.
- **Use the full Service name.** The sandbox does not resolve `<svc>.<ns>.svc`; use `<svc>.<ns>.svc.cluster.local`.
- **HTTPS only for passthrough.** A plain HTTP `tokenPassthrough` destination leaves the Agent `Ready`, but session creation fails.
- **Expired tokens give 403.** The stored token is refreshed only when the session owner sends again. Scheduled runs have no user token.
- **Static and passthrough credentials cannot share an origin in one Agent.** After step 9, `default-model-config` (static key) and `via-gateway` (passthrough) both point at the gateway origin. An Agent that references both, for example one as a compaction summarizer, is rejected at compilation. Keep each Agent on one of them.
- **The admission rules also block the kagent UI** from creating EgressPolicies and direct ModelConfigs. That is the intent: exceptions go through Git.
- **A per-agent allowlist for models and MCP servers is not a built-in setting today.** Per-user and per-group rules are built in (this part). Per-team rules work on the Actor token's `atespace` claim. Per-agent rules need one of:
  - a distinct audience per ModelConfig or RemoteMCPServer, matched in gateway CEL together with the Substrate-set `atespace` claim (step 10, _Unverified_). The audience is requested by the ModelConfig's author, so pair it with RBAC: only the platform team may write ModelConfigs in agent namespaces;
  - an external authorization service that sends the Actor token to `kagent.api.v1.AgentIdentityService/ResolveAgentIdentity` on the controller (`:8083`, audience `kagent-agent-info`) and decides on the returned Agent name (_Unverified_ end to end).
- **The model endpoint relies on `entra-jwt` targeting the Gateway.** If you scoped `entra-jwt` to selected routes in part 04, the models in this part have no JWT check: target the Gateway again.
- **Actor tokens cannot reach `/mcp` as configured.** `governed-mcp-signin` uses `jwtAuthentication.mcp`, which allows exactly one provider. An agent-identity MCP path needs its own route and policy.
- **An agent sends either the user token or its own Actor token** to a given server, never both.
- **Actor tokens name the namespace and the session, not the agent.** Claims: `iss` `https://idp.ate-system.svc`, `sub` `actor/<ns>/session-<id>`, `actor.ate.dev` `{atespace, actorName, actorUID}`.
- **Step 10.** _Unverified:_ gateway CEL on `jwt['actor.ate.dev']`, `in jwt.aud`, the `idp` Service on port 443, and the ServiceDNS bundle as the IdP's trust root. In native certificate mode the bundle is a ClusterTrustBundle, not the ConfigMap shown.

## References

- [Token propagation](https://docs.solo.io/kagent/latest/security/token-propagation/)
- [Use agentgateway as a model provider](https://docs.solo.io/kagent/latest/setup/model-providers/byo-agentgateway/)
- [About model providers](https://docs.solo.io/kagent/latest/setup/model-providers/about-model-providers/)
- [About tools](https://docs.solo.io/kagent/latest/skills-and-mcp/about-tools/)
- [Egress policies](https://docs.solo.io/kagent/latest/agents/egress-policies/)
- [Egress control](https://docs.solo.io/kagent/latest/about/substrate-runtime/networking-and-egress/)
- [Identity (Actor tokens and Agent lookup)](https://docs.solo.io/kagent/latest/about/substrate-runtime/identity/)
- [Entra ID for kagent](https://docs.solo.io/kagent/latest/security/idp/entra/)
- [Virtual models](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/models/virtual/)
- [Model failover](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/failover/)
- [Role-based access to LLMs](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/llm/rbac/)
- [JWT authorization](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/authorization/jwt/)
- [Bring your own external auth service](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/security/extauth/byo-ext-auth-service/)
- [View access logs](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/observability/access-logs/view/)
- [CEL reference](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/reference/cel/)
- Kubernetes: Validating Admission Policy (kubernetes.io)
