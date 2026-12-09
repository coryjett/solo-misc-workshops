# 01 · Migrate agentgateway to Enterprise

Install Solo Enterprise for agentgateway next to the open source control plane, move your Gateway to it, and prove that the same requests get the same answers.

**Type:** Do · **Time:** 90 min · **Proves:** Existing routes and policies keep working on Enterprise

## Goal

- Enterprise control plane `v2026.11.1` runs in its own namespace, next to open source agentgateway.
- The shared `agentgateway.dev` CRDs are owned by the Enterprise CRD release.
- Your Gateway is served by the `enterprise-agentgateway` GatewayClass, by one of two cutovers:
  - **A. Canary Gateway**: a second Gateway with a new load balancer, then a DNS switch. No downtime.
  - **B. In-place switch**: patch `gatewayClassName` on the existing Gateway. A few seconds of interruption.
- The open source control plane is uninstalled. The `agentgateway-crds` release stays.
- Success: the before and after outputs of the request check are identical: the same tools per user, the same allowed call, the same denied call.

## Before you start

- Lab 00 done: `$BACKUP_DIR` holds the export, the Helm values and the Gateway address.
- An agentgateway Enterprise trial license in `AGENTGATEWAY_LICENSE_KEY`.
- Two or more user access tokens for an MCP route on your gateway, from your identity provider as it works today. Users with different access are best: one who may call a tool, one who may not.
- `source env.sh`. `GATEWAY_NS` is the namespace of your Gateway; it stays the same through this lab. Only the control plane moves to `$AGW_ENT_NS`.
- New variables in this lab:

```bash
export CANARY_GATEWAY_NAME="agentgateway-ent"         # option A only: name of the new Gateway
export CHECK_URL="https://${GATEWAY_HOST}/mcp"        # MCP URL that clients use today
export TOKENS_DIR="$BACKUP_DIR/tokens"                # one file per user: <label>.jwt
export CHECK_TOOL="<tool-name>"                       # a tool one user may call and another may not
export CHECK_TOOL_ARGS='{}'                           # JSON arguments for CHECK_TOOL
export OSS_AGW_VERSION="v1.8.1"                       # your open source chart version, from lab 00
```

- Save each user token to `$TOKENS_DIR/<label>.jwt` and run `chmod 600 "$TOKENS_DIR"/*.jwt`. Tokens expire, so refresh them before each check run.
- The check script is [`manifests/01-check-requests.sh`](../manifests/01-check-requests.sh). It needs `curl` and `jq`. It speaks plain MCP over HTTP (initialize, tools/list, tools/call) and never prints a token.

## Steps

**1. Capture the "before" answers**

- **Run:**

```bash
mkdir -p "$TOKENS_DIR" && chmod 700 "$TOKENS_DIR"
bash manifests/01-check-requests.sh | tee "$BACKUP_DIR/check-before.txt"
```

- **See:**
  - One block per user and one `anonymous` block, for example:

```text
## user=dev-user
initialize: http=200
tools/list: http=200 tools=get_issue,list_issues
tools/call list_issues: http=200 ok

## user=plain-user
initialize: http=200
tools/list: http=200 tools=list_issues
tools/call list_issues: http=200 error=-32602

## user=anonymous
initialize: http=401
```

  - This file is the baseline. Every later check is a `diff` against it.

**2. Confirm the starting point**

- **Run:**

```bash
kubectl --context "$KCTX" get gatewayclass
helm --kube-context "$KCTX" list -n "$AGW_OSS_NS"
```

- **See:**
  - `agentgateway` with controller `agentgateway.dev/agentgateway`, `ACCEPTED True`.
  - Releases `agentgateway-crds` and `agentgateway` in `$AGW_OSS_NS`.

**3. Create the Enterprise namespace and license Secret**

- **Run:**

```bash
kubectl --context "$KCTX" create namespace "$AGW_ENT_NS" --dry-run=client -o yaml \
  | kubectl --context "$KCTX" apply -f -

# printf is a shell builtin, so the key does not appear in the process list.
printf '%s' "$AGENTGATEWAY_LICENSE_KEY" | kubectl --context "$KCTX" create secret generic \
  enterprise-agentgateway-license -n "$AGW_ENT_NS" \
  --from-file=enterprise-agentgateway-license-key=/dev/stdin
```

- **See:**
  - `namespace/agentgateway-enterprise-system created` (or `unchanged`).
  - `secret/enterprise-agentgateway-license created`.
  - The Enterprise namespace must differ from `$AGW_OSS_NS`. In the OSS namespace the Enterprise GatewayClass is not created.

**4. Hand the shared CRDs to the Enterprise CRD release**

- **Run:**

```bash
for crd in $(kubectl --context "$KCTX" get crd \
  -o jsonpath='{range .items[?(@.spec.group=="agentgateway.dev")]}{.metadata.name}{"\n"}{end}'); do
  kubectl --context "$KCTX" annotate crd "$crd" \
    meta.helm.sh/release-name=enterprise-agentgateway-crds \
    meta.helm.sh/release-namespace="$AGW_ENT_NS" \
    --overwrite
  kubectl --context "$KCTX" label crd "$crd" \
    app.kubernetes.io/managed-by=Helm \
    --overwrite
done
```

- **See:**
  - `annotated` and `labeled` for the four CRDs: `agentgatewaybackends`, `agentgatewaymodels`, `agentgatewayparameters`, `agentgatewaypolicies`.
  - Without this step, the next `helm` command fails with an ownership conflict.

**5. Install the Enterprise CRDs**

- **Run:**

```bash
helm --kube-context "$KCTX" upgrade -i enterprise-agentgateway-crds \
  oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts/enterprise-agentgateway-crds \
  --namespace "$AGW_ENT_NS" --create-namespace \
  --version "$AGW_ENT_VERSION"
kubectl --context "$KCTX" get crd | grep -E 'agentgateway|solo.io'
```

- **See:**
  - `STATUS: deployed`.
  - The four `agentgateway.dev` CRDs, plus the Enterprise ones, such as `enterpriseagentgatewaypolicies.enterpriseagentgateway.solo.io`, `authconfigs.extauth.solo.io` and `ratelimitconfigs.ratelimit.solo.io`.
  - The `agentgateway.dev` schemas are identical in both charts, so existing objects are untouched.

**6. Install the Enterprise control plane**

- **Run:**

```bash
helm --kube-context "$KCTX" upgrade -i enterprise-agentgateway \
  oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts/enterprise-agentgateway \
  --namespace "$AGW_ENT_NS" \
  --version "$AGW_ENT_VERSION" \
  -f manifests/01-enterprise-agentgateway-values.yaml
```

- **See:**
  - `STATUS: deployed`.
  - [`01-enterprise-agentgateway-values.yaml`](../manifests/01-enterprise-agentgateway-values.yaml) sets `licensing.createSecret: false`, so the chart reads the Secret from step 3. The key is never passed with `--set` and is not stored in the Helm release.

**7. Verify both control planes**

- **Run:**

```bash
kubectl --context "$KCTX" get pods -n "$AGW_ENT_NS"
kubectl --context "$KCTX" get gatewayclass
```

- **See:**
  - An `enterprise-agentgateway-...` pod `Running`.
  - Three classes, all `ACCEPTED True`:

```text
NAME                               CONTROLLER                        ACCEPTED
agentgateway                       agentgateway.dev/agentgateway     True
enterprise-agentgateway            solo.io/enterprise-agentgateway   True
enterprise-agentgateway-waypoint   solo.io/enterprise-agentgateway   True
```

  - Two control planes running side by side is expected. Each only reconciles Gateways of its own class.
  - Traffic is unchanged at this point. Run the check again if you want proof: `diff` shows nothing.

**8. Choose a cutover**

- **A. Canary Gateway** (next section): zero downtime and an explicit roll back point. Costs a second load balancer and a DNS change.
- **B. In-place switch** (section after): no DNS change. Expect a few seconds of dropped connections.
- Do one of them, then continue at step 9.

### Cutover A: canary Gateway

**A1. Create the canary Gateway from your existing one**

- **Run:**

```bash
kubectl --context "$KCTX" get gateway "$GATEWAY_NAME" -n "$GATEWAY_NS" -o yaml \
  | yq '(.metadata = {"name": strenv(CANARY_GATEWAY_NAME), "namespace": .metadata.namespace, "labels": (.metadata.labels // {})})
        | del(.metadata.labels | select(length == 0))
        | .spec.gatewayClassName = "enterprise-agentgateway"
        | del(.spec.addresses)
        | del(.status)' \
  > "$BACKUP_DIR/canary-gateway.yaml"
cat "$BACKUP_DIR/canary-gateway.yaml"
kubectl --context "$KCTX" apply -f "$BACKUP_DIR/canary-gateway.yaml"
```

- **See:**
  - The same listeners, hostnames and TLS certificate references as your Gateway, with the new name and class.
  - `spec.addresses` is removed, so the canary does not ask for the address the old Gateway holds.
  - Labels are kept, so policies that select Gateways by label (`targetSelectors`) also select the canary.

**A2. Attach your routes to both Gateways**

- **Run:**

```bash
for kind in httproutes grpcroutes; do
  kubectl --context "$KCTX" get "$kind" -A -o json \
  | jq -c --arg gw "$GATEWAY_NAME" --arg gns "$GATEWAY_NS" --arg canary "$CANARY_GATEWAY_NAME" '
      .items[] | . as $r
      | [ $r.spec.parentRefs[]? | select(.name == $gw and ((.kind // "Gateway") == "Gateway")
          and ((.namespace // $r.metadata.namespace) == $gns)) ] as $mine
      | select(($mine | length) > 0)
      | select([ $r.spec.parentRefs[] | select(.name == $canary) ] | length == 0)
      | {ns: $r.metadata.namespace, name: $r.metadata.name,
         patch: {spec: {parentRefs: ($r.spec.parentRefs + [ $mine[] | .name = $canary | .namespace = $gns ])}}}' \
  | while read -r item; do
      kubectl --context "$KCTX" patch "$kind" "$(jq -r .name <<<"$item")" -n "$(jq -r .ns <<<"$item")" \
        --type=merge -p "$(jq -c .patch <<<"$item")"
    done
done
```

- **See:**
  - `httproute.gateway.networking.k8s.io/<name> patched` for each route on your Gateway.
  - Each route now has a second `parentRef` to the canary, with the same `sectionName` and `port` as the first.
  - Running the loop twice does not add a third entry.
  - If Argo CD or another tool manages your routes, make this change in Git instead, or the tool reverts it.

**A3. Attach Gateway-level policies to the canary too**

- **Run:**

```bash
kubectl --context "$KCTX" get agentgatewaypolicies.agentgateway.dev -n "$GATEWAY_NS" -o json \
| jq -c --arg gw "$GATEWAY_NAME" --arg canary "$CANARY_GATEWAY_NAME" '
    .items[] | . as $p
    | [ $p.spec.targetRefs[]? | select(.kind == "Gateway" and .name == $gw) ] as $mine
    | select(($mine | length) > 0)
    | select([ $p.spec.targetRefs[] | select(.name == $canary) ] | length == 0)
    | {name: $p.metadata.name,
       patch: {spec: {targetRefs: ($p.spec.targetRefs + [ $mine[] | .name = $canary ])}}}' \
| while read -r item; do
    kubectl --context "$KCTX" patch agentgatewaypolicies.agentgateway.dev "$(jq -r .name <<<"$item")" \
      -n "$GATEWAY_NS" --type=merge -p "$(jq -c .patch <<<"$item")"
  done
```

- **See:**
  - Each policy that targets your Gateway by name now also targets the canary. A policy holds up to 16 `targetRefs`.
  - Policies that target routes or backends need no change: those objects are shared by both Gateways.

**A4. Wait for the canary and read its address**

- **Run:**

```bash
kubectl --context "$KCTX" wait gateway "$CANARY_GATEWAY_NAME" -n "$GATEWAY_NS" \
  --for=condition=Programmed --timeout=5m
export CANARY_ADDRESS=$(kubectl --context "$KCTX" get gateway "$CANARY_GATEWAY_NAME" -n "$GATEWAY_NS" \
  -o jsonpath='{.status.addresses[0].value}')
echo "$CANARY_ADDRESS"
kubectl --context "$KCTX" get svc "$CANARY_GATEWAY_NAME" -n "$GATEWAY_NS" -o yaml | yq '.metadata.annotations, .spec.type'
```

- **See:**
  - `condition met`, and a new load balancer hostname or IP.
  - Service annotations that match the ones you recorded in lab 00 (`$BACKUP_DIR/raw/gateway-service.yaml`). If your load balancer settings come from an `AgentgatewayParameters` on the OSS GatewayClass, they are missing here. See Notes.

**A5. Run the check against the canary**

- **Run:**

```bash
CHECK_CONNECT_TO="$CANARY_ADDRESS" bash manifests/01-check-requests.sh | tee "$BACKUP_DIR/check-canary.txt"
diff "$BACKUP_DIR/check-before.txt" "$BACKUP_DIR/check-canary.txt" && echo "SAME"
```

- **See:**
  - `SAME`. Requests reach the canary by address while the hostname and TLS name stay `$GATEWAY_HOST`.
  - Any difference is a finding. Fix it before you touch DNS (see Notes for the usual causes).

**A6. Switch DNS**

- **Run:**

```bash
# In your DNS tool: lower the TTL of $GATEWAY_HOST first and wait one old TTL.
# Then point $GATEWAY_HOST at $CANARY_ADDRESS (for example a CNAME or an alias record).
dig +short "$GATEWAY_HOST"
bash manifests/01-check-requests.sh | tee "$BACKUP_DIR/check-after.txt"
diff "$BACKUP_DIR/check-before.txt" "$BACKUP_DIR/check-after.txt" && echo "SAME"
```

- **See:**
  - `dig` returns the canary address.
  - `SAME`.
  - Both Gateways serve traffic during the switch, so clients with a cached answer still work.

**A7. Retire the old Gateway**

- **Run:**

```bash
# Wait until the old Gateway gets no traffic (proxy logs or metrics), at least one full TTL.
for kind in httproutes grpcroutes; do
  kubectl --context "$KCTX" get "$kind" -A -o json \
  | jq -c --arg gw "$GATEWAY_NAME" --arg gns "$GATEWAY_NS" --arg canary "$CANARY_GATEWAY_NAME" '
      .items[] | . as $r
      | select([ $r.spec.parentRefs[]? | select(.name == $gw and ((.namespace // $r.metadata.namespace) == $gns)) ] | length > 0)
      | select([ $r.spec.parentRefs[] | select(.name == $canary) ] | length > 0)
      | {ns: $r.metadata.namespace, name: $r.metadata.name,
         patch: {spec: {parentRefs: [ $r.spec.parentRefs[] | select((.name == $gw and ((.namespace // $r.metadata.namespace) == $gns)) | not) ]}}}' \
  | while read -r item; do
      kubectl --context "$KCTX" patch "$kind" "$(jq -r .name <<<"$item")" -n "$(jq -r .ns <<<"$item")" \
        --type=merge -p "$(jq -c .patch <<<"$item")"
    done
done
kubectl --context "$KCTX" get agentgatewaypolicies.agentgateway.dev -n "$GATEWAY_NS" -o json \
| jq -c --arg gw "$GATEWAY_NAME" --arg canary "$CANARY_GATEWAY_NAME" '
    .items[] | . as $p
    | select([ $p.spec.targetRefs[]? | select(.kind == "Gateway" and .name == $gw) ] | length > 0)
    | select([ $p.spec.targetRefs[] | select(.name == $canary) ] | length > 0)
    | {name: $p.metadata.name,
       patch: {spec: {targetRefs: [ $p.spec.targetRefs[] | select((.kind == "Gateway" and .name == $gw) | not) ]}}}' \
| while read -r item; do
    kubectl --context "$KCTX" patch agentgatewaypolicies.agentgateway.dev "$(jq -r .name <<<"$item")" \
      -n "$GATEWAY_NS" --type=merge -p "$(jq -c .patch <<<"$item")"
  done
kubectl --context "$KCTX" delete gateway "$GATEWAY_NAME" -n "$GATEWAY_NS"
```

- **See:**
  - Routes and policies reference only the canary. The loops only touch objects that already reference the canary, so a route you did not attach in A2 is left alone (and still points at the old Gateway: fix it before the delete).
  - The old Gateway and its load balancer are deleted.
  - In `env.sh`, set `GATEWAY_NAME` to the canary's name (the value of `$CANARY_GATEWAY_NAME`, written out). Later labs use `$GATEWAY_NAME`, and `GW_INTERNAL_URL` follows it. `GATEWAY_NS` does not change.

### Cutover B: in-place switch

**B1. Move class-level proxy settings to the Gateway (only if lab 00 step 8 found any)**

- **Run:**

```bash
kubectl --context "$KCTX" get gatewayclass agentgateway -o jsonpath='{.spec.parametersRef}{"\n"}'
# If this prints a parametersRef, reference the same AgentgatewayParameters from the Gateway:
# kubectl --context "$KCTX" patch gateway "$GATEWAY_NAME" -n "$GATEWAY_NS" --type=merge \
#   -p '{"spec":{"infrastructure":{"parametersRef":{"group":"agentgateway.dev","kind":"AgentgatewayParameters","name":"<name>"}}}}'
```

- **See:**
  - Empty output: nothing to move.
  - Settings on the `agentgateway` GatewayClass do not follow the Gateway to the Enterprise class. Settings referenced from the Gateway itself travel with it.

**B2. Watch for dropped requests (second terminal)**

- **Run:**

```bash
kubectl --context "$KCTX" run curl-test -it --rm --image=curlimages/curl --restart=Never \
  --env="URL=http://${GATEWAY_NAME}.${GATEWAY_NS}.svc.cluster.local/" --env="HOST=${GATEWAY_HOST}" -- \
  sh -c 'prev=""; while true; do
    s=$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "$URL" -H "host: $HOST")
    if [ "$s" != "$prev" ]; then echo "$(date +%T) HTTP $s"; prev="$s"; fi
    sleep 0.25
  done'
```

- **See:**
  - One line with the steady status code, for example `HTTP 401` for an MCP route without a token.
  - During the switch, lines such as `HTTP 000` (no answer) appear, then the steady code returns. The time between them is your interruption.
  - Adjust `URL` if your listener is not on port 80.

**B3. Switch the GatewayClass**

- **Run:**

```bash
kubectl --context "$KCTX" patch gateway "$GATEWAY_NAME" -n "$GATEWAY_NS" --type=merge \
  -p '{"spec":{"gatewayClassName":"enterprise-agentgateway"}}'
kubectl --context "$KCTX" get pods -n "$GATEWAY_NS" -w
```

- **See:**
  - A new proxy pod starts while the old one terminates.
  - Stop the watch with Ctrl+C once the new pod is `1/1 Running`.

**B4. Verify the Gateway and the address**

- **Run:**

```bash
kubectl --context "$KCTX" get gateway "$GATEWAY_NAME" -n "$GATEWAY_NS"
kubectl --context "$KCTX" get svc "$GATEWAY_NAME" -n "$GATEWAY_NS" -o jsonpath='{.status.loadBalancer.ingress}{"\n"}'
cat "$BACKUP_DIR/gateway-address.txt"
bash manifests/01-check-requests.sh | tee "$BACKUP_DIR/check-after.txt"
diff "$BACKUP_DIR/check-before.txt" "$BACKUP_DIR/check-after.txt" && echo "SAME"
```

- **See:**
  - `CLASS enterprise-agentgateway`, `PROGRAMMED True`.
  - The same load balancer address as in lab 00. If it changed, update DNS (see Notes).
  - `SAME`.
  - Stop the curl pod in the second terminal. It deletes itself (`--rm`).

### After either cutover

**9. Uninstall the open source control plane**

- **Run:**

```bash
kubectl --context "$KCTX" get gateway -A -o json \
  | jq -r '.items[] | select(.spec.gatewayClassName=="agentgateway") | "\(.metadata.namespace)/\(.metadata.name)"'
helm --kube-context "$KCTX" uninstall agentgateway -n "$AGW_OSS_NS"
helm --kube-context "$KCTX" list -A --filter agentgateway
```

- **See:**
  - The first command prints nothing: no Gateway is left on the OSS class. If it prints any, migrate them first.
  - `release "agentgateway" uninstalled`.
  - `agentgateway-crds` is still listed. **Do not uninstall it** and do not delete the `agentgateway.dev` CRDs. The Enterprise control plane needs them, and deleting a CRD deletes every object of that kind.
  - Optional: `kubectl --context "$KCTX" delete gatewayclass agentgateway`. With no OSS control plane it does nothing.

**10. Optional: move a policy to EnterpriseAgentgatewayPolicy, one at a time**

- Not needed for the migration. Every `AgentgatewayPolicy` keeps working on Enterprise. Move a policy only when you want an Enterprise-only field on it (for example `entExtAuth`, `entRateLimit`, `entTokenExchange`).
- **Run:**

```bash
export POLICY="<policy-name>"
kubectl --context "$KCTX" get agentgatewaypolicies.agentgateway.dev "$POLICY" -n "$GATEWAY_NS" -o yaml \
  | yq '.apiVersion = "enterpriseagentgateway.solo.io/v1alpha1"
        | .kind = "EnterpriseAgentgatewayPolicy"
        | (.metadata = {"name": .metadata.name, "namespace": .metadata.namespace, "labels": (.metadata.labels // {})})
        | del(.metadata.labels | select(length == 0))
        | del(.status)' > "$BACKUP_DIR/ent-policy-$POLICY.yaml"
kubectl --context "$KCTX" apply --dry-run=server -f "$BACKUP_DIR/ent-policy-$POLICY.yaml"
kubectl --context "$KCTX" apply -f "$BACKUP_DIR/ent-policy-$POLICY.yaml" \
  && kubectl --context "$KCTX" delete agentgatewaypolicies.agentgateway.dev "$POLICY" -n "$GATEWAY_NS"
bash manifests/01-check-requests.sh | diff "$BACKUP_DIR/check-before.txt" - && echo "SAME"
```

- **See:**
  - The server dry run accepts the object. The Enterprise policy is a superset: every top-level field of the OSS policy (`targetRefs`, `targetSelectors`, `traffic`, `backend`, `frontend`) exists in it.
  - `SAME` after the swap. Move the next policy only after this one passes.

## Check

- **Run:**

```bash
kubectl --context "$KCTX" get gateway -A
helm --kube-context "$KCTX" list -A --filter agentgateway
bash manifests/01-check-requests.sh | diff "$BACKUP_DIR/check-before.txt" - && echo "SAME"
```

- **See:**
  - Every Gateway shows `CLASS enterprise-agentgateway` and `PROGRAMMED True`.
  - Releases: `agentgateway-crds` (OSS, kept), `enterprise-agentgateway-crds`, `enterprise-agentgateway`. No `agentgateway` release.
  - `SAME`: the same tools per user, the same allowed call, the same denied call, the same `401` without a token.

## Roll back

- **Before step 9 (OSS control plane still installed):**
  - Cutover A, before the DNS switch: `kubectl --context "$KCTX" delete -f "$BACKUP_DIR/canary-gateway.yaml"`, then restore routes and policies to their lab 00 state: `kubectl --context "$KCTX" apply -f "$BACKUP_DIR/clean/httproutes.gateway.networking.k8s.io.yaml"` (same for `grpcroutes` and `agentgatewaypolicies`). The exported objects have no canary references.
  - Cutover A, after the DNS switch: point DNS back at the old address in `$BACKUP_DIR/gateway-dns.txt`. The old Gateway still serves until A7.
  - Cutover B: patch the class back with `kubectl --context "$KCTX" patch gateway "$GATEWAY_NAME" -n "$GATEWAY_NS" --type=merge -p '{"spec":{"gatewayClassName":"agentgateway"}}'`. Expect the same few seconds of interruption.
- **After step 9:** reinstall the OSS control plane first, with the values you saved in lab 00, then use the roll back above.

```bash
helm --kube-context "$KCTX" upgrade -i agentgateway oci://cr.agentgateway.dev/charts/agentgateway \
  -n "$AGW_OSS_NS" --version "$OSS_AGW_VERSION" \
  -f "$BACKUP_DIR/helm/${AGW_OSS_NS}_agentgateway.user-values.yaml"
```

- **Enterprise control plane:** `helm --kube-context "$KCTX" uninstall enterprise-agentgateway -n "$AGW_ENT_NS"` only after no Gateway uses the Enterprise class. Do not uninstall `enterprise-agentgateway-crds`: it now owns the shared `agentgateway.dev` CRDs.
- **One moved policy:** `kubectl --context "$KCTX" apply -f "$BACKUP_DIR/clean/agentgatewaypolicies.agentgateway.dev.yaml"` restores the OSS policies; then delete the `EnterpriseAgentgatewayPolicy` you created.

## Notes

- **Measured on kind (Solo CI):** the in-place switch (cutover B) interrupted traffic for 2.2 to 2.7 seconds (about 21 to 28 failed requests at one every 100 ms), all connection errors, never a wrong auth answer. Checks passed again about 5 seconds after the patch. The Deployment and Service names stay the same. _Unverified:_ the same numbers behind an AWS load balancer.
- **Proven unchanged on Enterprise (Solo CI):** open source `AgentgatewayPolicy` with JWT authentication and MCP tool authorization gave identical results on both cutovers.
- **Leftovers after `helm uninstall agentgateway`, all harmless:** the open source `agentgateway` GatewayClass stays (still Accepted); policy status keeps an old ancestor entry for it; `helm list` still shows `agentgateway-crds`. Delete the GatewayClass by hand if you like. Do not uninstall `agentgateway-crds`: the CRDs now belong to the Enterprise release.

- **The Enterprise namespace matters.** Installed in the OSS namespace, the Enterprise chart does not create the `enterprise-agentgateway` GatewayClass.
- **Cutover A gives a new address.** The canary Gateway is a new object, so it gets a new load balancer. Clients follow only after the DNS switch.
- **Cutover B interrupts briefly.** The docs say connections are interrupted for "typically several seconds" while the new proxy is provisioned.
- **Same AWS NLB on cutover B.** The docs say the in-place switch reuses the same Gateway and address. _Unverified:_ that the same AWS load balancer (and its hostname) is kept on EKS. Step B4 compares the address with lab 00; if it changed, update DNS as in A6.
- **AgentgatewayParameters after the class switch.** _Unverified:_ at run time. Reading the Enterprise controller source, it applies `AgentgatewayParameters` referenced from the Gateway (`spec.infrastructure.parametersRef`) and from its own GatewayClass. Parameters attached to the OSS `agentgateway` GatewayClass are not read for an Enterprise Gateway. Step B1 moves them to the Gateway. Confirm proxy replicas, resources and Service annotations after the switch.
- **Usual causes of a diff in A5:** a policy that targets the Gateway by name and was not patched in A3; a `ListenerSet` or another kind attached to the old Gateway that the A2 loop does not cover (it handles HTTPRoute and GRPCRoute); TLS certificate Secrets in another namespace without a `ReferenceGrant` for the canary.
- **Policy swap order.** Step 10 applies the Enterprise policy, then deletes the OSS one, so both exist for a moment. Which one wins while both target the same object is not documented (_Unverified_). Do the swap in a quiet period.
- **Tokens in the check.** The script reads each token from a file into a header file, so tokens never appear in the process list or in the output.
- **Docs drift.** The migration and Argo CD pages used here were read from the docs source on the date of this guide. Re-read them before you run this in production.

## References

- [Migrate from open source agentgateway](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/migrate/)
- [Install with Helm](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/helm/)
- [Licensing](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/licensing/)
- [Uninstall](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/operations/uninstall/)
