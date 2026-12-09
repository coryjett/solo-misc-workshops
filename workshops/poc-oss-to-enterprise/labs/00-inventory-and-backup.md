# 00 · Inventory and back up what you run today

Record what runs today and export every gateway and kagent object to files, so each later part has a known starting point and a way back.

**Time:** 45 min · **Proves:** Safe starting point

## Goal

- A written record of versions: Kubernetes, Helm releases, chart versions, CRD API versions.
- The kagent line you run (0.x or 1.0), which decides the path in part 02.
- Every `agentgateway.dev`, Gateway API and kagent object exported to YAML, cleaned so it can be re-applied.
- The Gateway's current load balancer address and DNS answer, for the cutover in part 01.
- A database dump, if kagent uses an external PostgreSQL today.
- Success: a backup folder you could rebuild the gateway and kagent configuration from.

## Before you start

- Read-only access is enough for every step except the optional database dump.
- Tools: `kubectl`, `helm`, `jq`, `yq` (v4), and `pg_dump` if you dump a database.
- `source env.sh`. This part uses `BACKUP_DIR`, `GATEWAY_NAME`, `GATEWAY_NS`, `GATEWAY_HOST`, `AGW_OSS_NS` and `KAGENT_NS` from it. `BACKUP_DIR` is a fixed path, so every later part finds the same folder.
- New in this part (step 9 only): `KAGENT_DB_URL`, the connection string of an external kagent database. Set it in your shell from your secret manager, not in `env.sh`.
- Create the folder:

```bash
mkdir -p "$BACKUP_DIR"/{raw,clean,crds,helm,secrets}
chmod 700 "$BACKUP_DIR/secrets" "$BACKUP_DIR/helm"
```

- The `secrets/` and `helm/` folders will hold credentials. Keep the backup folder out of Git and off shared drives.

## Steps

**1. Record cluster and Helm versions**

- **Run:**

```bash
kubectl --context "$KCTX" version -o yaml > "$BACKUP_DIR/kubernetes-version.yaml"
kubectl --context "$KCTX" get nodes -o wide > "$BACKUP_DIR/nodes.txt"
helm --kube-context "$KCTX" list -A -o yaml > "$BACKUP_DIR/helm-releases.yaml"
helm --kube-context "$KCTX" list -A --filter 'agentgateway|kagent|substrate'
```

- **See:**
  - `serverVersion` in `kubernetes-version.yaml`. Part 02 needs Kubernetes 1.34 or newer.
  - Releases named `agentgateway-crds` and `agentgateway` in `$AGW_OSS_NS`, with chart versions such as `agentgateway-v1.8.1`.
  - Releases `kagent-crds` and `kagent` in `$KAGENT_NS`. With kagent 1.0 you also see `substrate-crds`, `substrate-podcert`, `substrate-atelet` and `substrate`.

**2. Save the Helm values of each release**

- **Run:**

```bash
for rel in $(helm --kube-context "$KCTX" list -A --filter 'agentgateway|kagent|substrate' -o json | jq -r '.[] | "\(.namespace)/\(.name)"'); do
  ns="${rel%/*}"; name="${rel#*/}"
  helm --kube-context "$KCTX" get values "$name" -n "$ns" -o yaml > "$BACKUP_DIR/helm/${ns}_${name}.user-values.yaml"
  helm --kube-context "$KCTX" get values "$name" -n "$ns" --all -o yaml > "$BACKUP_DIR/helm/${ns}_${name}.all-values.yaml"
done
ls -l "$BACKUP_DIR/helm"
```

- **See:**
  - Two files per release: the values you set, and the merged values.
  - These files can contain API keys or license keys. That is why `helm/` is mode 700.

**3. Decide the kagent path for part 02**

- **Run:**

```bash
kubectl --context "$KCTX" api-resources --api-group=kagent.dev -o name
kubectl --context "$KCTX" api-resources --api-group=api.kagent.dev -o name
kubectl --context "$KCTX" api-resources --api-group=ate.dev -o name
helm --kube-context "$KCTX" list -n "$KAGENT_NS" -o json | jq -r '.[] | "\(.name)\t\(.chart)"'
```

- **See:**

| You see | You run | Part 02 path |
|---|---|---|
| `agents.kagent.dev` (API `kagent.dev/v1alpha2`), chart `kagent-0.10.x` | kagent 0.x | **From 0.10.x**: rewrite each Agent |
| `agents.api.kagent.dev` (API `api.kagent.dev/v1alpha3`), chart `kagent-1.0.x`, `ate.dev` resources present | kagent 1.0 on Agent Substrate | **From 1.0.x**: re-apply exported files |

- Write the answer in `$BACKUP_DIR/README.txt`, for example `kagent line: 0.10.7`.

**4. Export the CRDs you depend on**

- **Run:**

```bash
for group in agentgateway.dev gateway.networking.k8s.io gateway.networking.x-k8s.io kagent.dev api.kagent.dev ate.dev; do
  kubectl --context "$KCTX" get crd -o json \
    | jq --arg g "$group" '{apiVersion:"v1", kind:"List", items:[.items[] | select(.spec.group==$g)]}' \
    | yq -P '.' > "$BACKUP_DIR/crds/${group}.yaml"
done
yq '.items[] | .metadata.name + "  " + ([.spec.versions[] | select(.served) | .name] | join(","))' "$BACKUP_DIR"/crds/*.yaml
```

- **See:**
  - One file per API group. Groups you do not use produce an empty list.
  - The served versions, for example `agentgatewaypolicies.agentgateway.dev  v1alpha1`.
  - These files are a reference. Part 01 does not delete or replace the `agentgateway.dev` CRDs, it only changes their Helm owner.

**5. Export every gateway and kagent object**

- **Run:**

```bash
CLEAN='del(.items[].status,
           .items[].metadata.managedFields,
           .items[].metadata.resourceVersion,
           .items[].metadata.uid,
           .items[].metadata.creationTimestamp,
           .items[].metadata.generation,
           .items[].metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])
       | del(.items[].metadata.annotations | select(length == 0))'

for group in agentgateway.dev gateway.networking.k8s.io gateway.networking.x-k8s.io kagent.dev api.kagent.dev ate.dev; do
  for res in $(kubectl --context "$KCTX" api-resources --api-group="$group" --verbs=list -o name); do
    kubectl --context "$KCTX" get "$res" -A -o yaml > "$BACKUP_DIR/raw/${res}.yaml"
    yq "$CLEAN" "$BACKUP_DIR/raw/${res}.yaml" > "$BACKUP_DIR/clean/${res}.yaml"
  done
done

for f in "$BACKUP_DIR"/clean/*.yaml; do printf '%5s  %s\n' "$(yq '.items | length' "$f")" "$(basename "$f")"; done
```

- **See:**
  - `raw/` keeps the objects exactly as the API returned them, status included.
  - `clean/` has the same objects without `status`, `managedFields`, `resourceVersion`, `uid`, `creationTimestamp`, `generation` and the last-applied annotation, so `kubectl apply` accepts them on another cluster.
  - A count per resource type, for example `12  httproutes.gateway.networking.k8s.io`.
  - Cluster-scoped kinds such as `gatewayclasses` are exported too. `-A` has no effect on them.

**6. Record the Secrets that objects reference**

- **Run:**

```bash
# Names only: a list you can review and keep in the backup notes.
yq '.items[] | .metadata.namespace + "/" + .metadata.name + "  secret=" + ((.spec.apiKeySecret // .spec.apiKeySecretRef // "") | tostring)' \
  "$BACKUP_DIR"/clean/modelconfigs.*.yaml 2>/dev/null
kubectl --context "$KCTX" get secrets -n "$KAGENT_NS" -o custom-columns=NAME:.metadata.name,TYPE:.type --no-headers \
  | grep -v 'helm.sh/release' > "$BACKUP_DIR/kagent-secret-names.txt"

# Full copies: credentials. Stored only in the mode 700 folder.
kubectl --context "$KCTX" get secrets -n "$KAGENT_NS" -o yaml \
  | yq 'del(.items[] | select(.type == "helm.sh/release.v1"))' > "$BACKUP_DIR/secrets/${KAGENT_NS}-secrets.yaml"
chmod 600 "$BACKUP_DIR/secrets/"*.yaml
```

- **See:**
  - Each ModelConfig with the Secret that holds its provider key.
  - A list of Secret names in the kagent namespace, without Helm release records.
  - Part 02 recreates these Secrets after the kagent reinstall. If your Secrets come from a secret manager, note that instead and skip the full copy.

**7. Record the Gateway address and DNS**

- **Run:**

```bash
kubectl --context "$KCTX" get gatewayclass -o wide | tee "$BACKUP_DIR/gatewayclasses.txt"
kubectl --context "$KCTX" get gateway -A -o wide | tee "$BACKUP_DIR/gateways.txt"
kubectl --context "$KCTX" get gateway "$GATEWAY_NAME" -n "$GATEWAY_NS" \
  -o jsonpath='{.spec.gatewayClassName}{"  "}{.status.addresses[*].value}{"\n"}' | tee "$BACKUP_DIR/gateway-address.txt"
kubectl --context "$KCTX" get svc "$GATEWAY_NAME" -n "$GATEWAY_NS" -o yaml > "$BACKUP_DIR/raw/gateway-service.yaml"
yq '.metadata.annotations, .spec.type, .status.loadBalancer.ingress' "$BACKUP_DIR/raw/gateway-service.yaml"
dig +short "$GATEWAY_HOST" | tee "$BACKUP_DIR/gateway-dns.txt"
```

- **See:**
  - Class `agentgateway` with controller `agentgateway.dev/agentgateway`.
  - Your Gateway, its class and its address, for example an AWS load balancer hostname.
  - The Service annotations that shape the AWS load balancer (scheme, type, subnets). Part 01 compares them after the cutover.
  - `gateway-dns.txt` shows what `$GATEWAY_HOST` resolves to today. Note the TTL of that record in your DNS tool too.

**8. Note where proxy settings come from**

- **Run:**

```bash
kubectl --context "$KCTX" get gatewayclass agentgateway -o jsonpath='{.spec.parametersRef}{"\n"}'
kubectl --context "$KCTX" get gateway -A -o json \
  | jq -r '.items[] | select(.spec.gatewayClassName=="agentgateway") | "\(.metadata.namespace)/\(.metadata.name)  \(.spec.infrastructure.parametersRef // "none")"'
```

- **See:**
  - Whether proxy settings (replicas, resources, Service annotations) come from an `AgentgatewayParameters` on the GatewayClass, on each Gateway, or nowhere.
  - Settings on the OSS GatewayClass stay on that class. Part 01 explains what that means for the cutover.

**9. Back up the kagent database (only if external)**

- **Run:**

```bash
# Only when kagent connects to a PostgreSQL that you run (look for a database URL or Secret in the helm/*.yaml files).
# Set KAGENT_DB_URL from your secret manager, not by typing it on a shared shell.
pg_dump "$KAGENT_DB_URL" --format=custom --file="$BACKUP_DIR/secrets/kagent-db.dump"
pg_restore --list "$BACKUP_DIR/secrets/kagent-db.dump" | head
```

- **See:**
  - A dump file and a table of contents from `pg_restore --list`.
  - The dump is a restore point for the old installation only. Enterprise kagent starts on a new database, and chat history does not carry over (see part 02).

## Check

- **Run:**

```bash
cat "$BACKUP_DIR/README.txt"
ls "$BACKUP_DIR" "$BACKUP_DIR/clean"
yq '.items | length' "$BACKUP_DIR"/clean/gateways.gateway.networking.k8s.io.yaml
kubectl --context "$KCTX" apply --dry-run=server -f "$BACKUP_DIR/clean/httproutes.gateway.networking.k8s.io.yaml" | head
```

- **See:**
  - The kagent line is written down.
  - `clean/` has a file for every resource type you use, with the counts you expect.
  - The server-side dry run accepts the cleaned routes (it reports `unchanged` or `configured (server dry run)`). Nothing is changed.
  - The Gateway address and DNS answer are recorded.

## Roll back

- Nothing to roll back. This part only reads from the cluster.
- To remove the backup, delete `$BACKUP_DIR`. Keep it until the POC ends.

## Notes

- The cleaned files keep `ownerReferences`. Objects that a controller creates (for example a Service that belongs to a Gateway) are recreated by the controller, so do not re-apply those by hand.
- `gateway.networking.x-k8s.io` covers experimental Gateway API kinds. It is empty unless you installed the experimental channel.
- Exporting `ate.dev` objects (kagent 1.0 only) is for reference. Part 02 does not re-apply them; Enterprise creates its own WorkerPool and Harnesses. _Unverified:_ re-applying self-made WorkerPools on Enterprise.
- For kagent 0.x, the Enterprise docs list these kinds for the 0.5.x export: Agents, AgentHarnesses, SandboxAgents, Memories, ToolServers, RemoteMCPServers, ModelConfigs, ModelProviderConfigs. The loop in step 5 exports whatever your cluster serves under `kagent.dev`, so it covers the open source 0.10.x set as well.
- Store the full Secret copies and the database dump the way you store other credentials. They are needed only for roll back.

## References

- [Migrate from open source agentgateway](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/migrate/)
- [Upgrade from 0.5.x (Solo Enterprise for kagent)](https://docs.solo.io/kagent/latest/operations/upgrade-from-0x/)
- [System requirements (Solo Enterprise for kagent)](https://docs.solo.io/kagent/latest/about/system-requirements/)
