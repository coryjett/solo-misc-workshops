# 02 · Migrate kagent to Enterprise on Agent Substrate

Reinstall kagent as Solo Enterprise for kagent on Agent Substrate on EKS, then re-create your agents from the files exported in part 00.

**Time:** 3 h · **Proves:** Agents re-created on Enterprise; Substrate on EKS

## Goal

- Solo Enterprise for kagent `2026.11.2` runs on Agent Substrate on your EKS cluster, in certificate compatibility mode.
- The Helm commands and values are generated once with `kagent install --dry-run --output-dir`, kept in Git, and applied from there.
- Your ModelConfigs, RemoteMCPServers and agents exist again as `api.kagent.dev/v1alpha3` objects.
- Success: every Agent reports `READY True`, and one chat over A2A gets an answer.

**This is a reinstall, not an upgrade.** The order is always: export (part 00), uninstall open source kagent, install Enterprise, re-apply. There is no in-place path:

- The Enterprise CLI refuses to install over releases from other charts: `install does not upgrade a release from other charts in place: run kagent uninstall first`.
- Uninstalling kagent deletes the kagent CRDs, and with them every kagent object in every namespace.
- Running 0.x and 1.x side by side on one cluster is not supported.
- Chat history and stored traces do not carry over. Enterprise starts on a new, empty database.

## Before you start

- Part 00 done. `$BACKUP_DIR/README.txt` says which kagent line you run. That picks the path in step 14:
  - **From 1.0.x**: the eight `api.kagent.dev/v1alpha3` CRDs are field-identical in open source 1.0 and Enterprise. You re-apply the exported files.
  - **From 0.10.x**: `kagent.dev/v1alpha2` objects must be converted, and every Agent is rewritten as AgentTemplate + Harness + Agent.
- Two license keys: `KAGENT_LICENSE_KEY` and `AGENTGATEWAY_LICENSE_KEY`. Agent Substrate runs its own Solo Enterprise agentgateway and needs the agentgateway key.
- A PostgreSQL instance for production use, for example Amazon RDS: PostgreSQL 14 or later for kagent (13 or later for Agent Substrate alone; 14 or later when shared). Admin credentials to create databases and users.
- Tools: `kubectl`, `helm` 3, `jq`, `yq` v4, `openssl`, `envsubst`, the Enterprise `kagent` CLI `2026.11.2`, and the open source `kagent` CLI you installed with (1.0.x path only).
- Permission to change the current kubectl context: the `kagent` CLI, `kubectl ate` and the exported `install.sh` act on the current context and have no context flag.
- `source env.sh`. This part uses `SUBSTRATE_VERSION`, `KAGENT_WORK_DIR`, `KAGENT_RELEASE` (`kagent`) and `OPENAI_API_KEY` (the default model provider key; see Notes to use another provider) from it.
- New variables in this part:

```bash
export KUBECTL_ATE_VERSION="1.1.0-alpha1"          # upstream release that publishes kubectl-ate
export KAGENT_CLUSTER_NAME="poc-eks"               # recorded on all telemetry; do not change later
export KAGENT_HARNESS="kagent-default"              # Harness for converted agents (0.10.x path)
export POSTGRES_HOST="<rds-endpoint>"               # PostgreSQL host name
export POSTGRES_OPTIONS="?sslmode=require"          # TLS for the connection strings
export PG_ADMIN_USER="<admin-user>"
export PG_ADMIN_PASSWORD="<admin-password>"         # better: read it from your secret manager
```

## Steps

**1. Check the EKS cluster**

- **Run:**

```bash
kubectl config use-context "$KCTX" && kubectl config current-context
kubectl --context "$KCTX" version -o json | jq -r '.serverVersion.gitVersion'
kubectl --context "$KCTX" api-resources --api-group=certificates.k8s.io
kubectl --context "$KCTX" get storageclass
kubectl --context "$KCTX" get nodes -o custom-columns=NAME:.metadata.name,CPU:.status.allocatable.cpu,MEM:.status.allocatable.memory,ARCH:.status.nodeInfo.architecture,OS:.status.nodeInfo.osImage
kubectl --context "$KCTX" get --raw /.well-known/openid-configuration | jq -r .issuer
```

- **See:**
  - The current context is `$KCTX`.
  - Server version `v1.34` or newer.
  - Only `certificatesigningrequests` in the certificates group. No `clustertrustbundles` and no `podcertificaterequests`. That means **certificate compatibility mode** (`usePodCertificateAPI: false`). EKS does not let you set API server feature gates, so expect this on EKS.
  - One StorageClass marked `(default)`. The bundled snapshot store (RustFS) claims a PersistentVolume.
  - Spare allocatable capacity: the default install requests about 2.92 vCPU and 5.25 GiB. Plan 8 vCPU and 16 GiB allocatable for the install plus agents; 6 vCPU and 8 GiB is the minimum that schedules.
  - The cluster's token issuer. EKS usually advertises an external `https://oidc.eks...` issuer; step 9 uses it.

**2. Prepare the nodes that run agents**

- Agents run as Actors inside Worker pods. A Worker pod that Kubernetes deletes gives its Actors time to suspend. A node that disappears does not: every Actor that is mid-turn on it crashes.
- On the node group that runs Workers:
  - Turn off automatic node replacement (automated upgrades, node expiry, consolidation). Do node upgrades by hand in a window.
  - Do not use Spot capacity, unless a failed turn is acceptable for those agents.
  - Do not scale the WorkerPool down while it serves traffic.
- Worker pods set no resource requests by default, so the scheduler reserves nothing for agents. Part 09 sets requests; size for concurrent turns, not for the number of agents.
- **Run:**

```bash
kubectl --context "$KCTX" get nodes -L eks.amazonaws.com/nodegroup -L eks.amazonaws.com/capacityType -L kubernetes.io/arch
```

- **See:**
  - Which node groups exist, and whether any are `SPOT`.
  - The architecture of each node. _Unverified:_ gVisor on arm64 nodes (see Notes).

**3. Create the databases on PostgreSQL**

- Follow **Create the databases, schemas, and users** in the PostgreSQL guide, **Password** tabs: the `kagent` database (schemas `kagent` and `enterprise`, roles `kagent_owner` and `kagent_readwrite`, users `kagent_owner_user` and `kagent_readwrite_user`) and the `substrate` database (schema `substrate`, roles `substrate_owner` and `substrate_readwrite`).
- Use new databases. Do not point Enterprise at the database of open source kagent; the controller refuses a database with an older migration table.
- **Run:**

```bash
# Generate the four passwords once and keep them in your secret manager.
export KAGENT_OWNER_PASSWORD="$(openssl rand -base64 24 | tr -d '/+=')"
export KAGENT_READWRITE_PASSWORD="$(openssl rand -base64 24 | tr -d '/+=')"
export SUBSTRATE_OWNER_PASSWORD="$(openssl rand -base64 24 | tr -d '/+=')"
export SUBSTRATE_READWRITE_PASSWORD="$(openssl rand -base64 24 | tr -d '/+=')"

# RDS is private, so open psql from a temporary pod (from the PostgreSQL guide), then run the guide's SQL.
kubectl --context "$KCTX" run psql-admin --rm -it --restart=Never --image=postgres:16 \
  --env="PGPASSWORD=$PG_ADMIN_PASSWORD" -- \
  psql "host=$POSTGRES_HOST port=5432 user=$PG_ADMIN_USER dbname=postgres sslmode=require" \
    -v kagent_owner_password="$KAGENT_OWNER_PASSWORD" \
    -v kagent_readwrite_password="$KAGENT_READWRITE_PASSWORD" \
    -v substrate_owner_password="$SUBSTRATE_OWNER_PASSWORD" \
    -v substrate_readwrite_password="$SUBSTRATE_READWRITE_PASSWORD"
```

- **See:**
  - The guide's verification queries return `t` for each role membership, and `kagent_owner` owns the `kagent` and `enterprise` schemas.
  - The passwords are visible in the pod spec while this pod runs. It deletes itself on exit (`--rm`).

**4. Render the values and export the Helm install**

- **Run:**

```bash
mkdir -p "$KAGENT_WORK_DIR/config"
for f in manifests/02-kagent-cli-config.yaml manifests/02-values-*.yaml; do
  envsubst '${KAGENT_NS} ${KAGENT_CLUSTER_NAME} ${SUBSTRATE_VERSION} ${KAGENT_ENT_VERSION}' \
    < "$f" > "$KAGENT_WORK_DIR/config/$(basename "$f")"
done

kagent --config "$KAGENT_WORK_DIR/config/02-kagent-cli-config.yaml" \
  install --namespace "$KAGENT_NS" --skip-database-setup \
  --dry-run --output-dir "$KAGENT_WORK_DIR/kagent-install"
ls -R "$KAGENT_WORK_DIR/kagent-install"
```

- **See:**
  - `Wrote Helm commands and values to .../kagent-install`. The cluster is not touched.
  - `README.md`, `install.sh`, and one values file per release: `kagent-crds`, `substrate-crds`, `substrate-podcert`, `substrate-atelet`, `substrate`, `kagent`.
  - `--skip-database-setup` makes the values point at your own PostgreSQL, not the evaluation database.
  - The input values are in `manifests/`: [`02-values-kagent.yaml`](../manifests/02-values-kagent.yaml), [`02-values-substrate.yaml`](../manifests/02-values-substrate.yaml), [`02-values-atelet.yaml`](../manifests/02-values-atelet.yaml), [`02-values-podcert.yaml`](../manifests/02-values-podcert.yaml), [`02-values-object-store.yaml`](../manifests/02-values-object-store.yaml).

**5. Review the export and commit it**

- **Run:**

```bash
cd "$KAGENT_WORK_DIR/kagent-install"
grep -n 'usePodCertificateAPI' values/*.yaml
grep -n -A2 'ateCa:' values/substrate-podcert.yaml
grep -n 'createSecret' values/kagent.yaml values/substrate.yaml
grep -rn 'KEY}' values/
sed -n '/Environment references/,/Run the script/p' README.md
cd -
```

- **See:**
  - `usePodCertificateAPI: false` in `substrate.yaml`, `substrate-atelet.yaml` and (as `enterprise.substrate.usePodCertificateAPI`) in `kagent.yaml`. The kagent and Substrate charts do not read each other's value, so all must say `false`.
  - `ateCa.enabled: true` for the pod certificate controller.
  - `createSecret: false` for both licenses: the charts read the Secrets you create in step 11.
  - Only environment references such as `${KAGENT_LICENSE_KEY}` and `${OPENAI_API_KEY}`, never a literal key. Helm does not expand them; `install.sh` passes each one with `--set-file` from a private temporary file.
  - Commit `kagent-install/` and `config/` to your GitOps repository (part 03). Review every values file first: the export copies your own values as written and does not remove secrets from them.

**6. Freeze and re-export the kagent objects**

- **Run:**

```bash
for group in kagent.dev api.kagent.dev ate.dev; do
  for res in $(kubectl --context "$KCTX" api-resources --api-group="$group" --verbs=list -o name); do
    kubectl --context "$KCTX" get "$res" -A -o yaml \
      | yq 'del(.items[].status, .items[].metadata.managedFields, .items[].metadata.resourceVersion,
                .items[].metadata.uid, .items[].metadata.creationTimestamp, .items[].metadata.generation,
                .items[].metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])' \
      > "$BACKUP_DIR/clean/${res}.yaml"
  done
done
kubectl --context "$KCTX" get secrets -n "$KAGENT_NS" -o yaml \
  | yq 'del(.items[] | select(.type == "helm.sh/release.v1"))' > "$BACKUP_DIR/secrets/${KAGENT_NS}-secrets.yaml"
```

- **See:**
  - The export from part 00 refreshed. From here on, stop changes to agents until step 14 is done.

**7. Uninstall open source kagent**

- **From 1.0.x:** use the open source CLI you installed with. It acts on the current context.

```bash
kubectl config current-context
kagent uninstall          # the open source CLI binary, not the Enterprise one
```

- **From 0.10.x:** remove the two Helm releases.

```bash
helm --kube-context "$KCTX" uninstall kagent -n "$KAGENT_NS"
helm --kube-context "$KCTX" uninstall kagent-crds -n "$KAGENT_NS"
```

- **Then, both paths, run:**

```bash
helm --kube-context "$KCTX" list -A --filter 'kagent|substrate'
kubectl --context "$KCTX" get crd | grep -E 'kagent\.dev|ate\.dev'
kubectl --context "$KCTX" get ns ate-system podcertificate-controller-system
```

- **See:**
  - No release left. If an upstream `substrate` release remains in `ate-system`, remove it: `helm --kube-context "$KCTX" uninstall substrate -n ate-system`. The exported `install.sh` does not run the CLI's safety check, so this step is the check.
  - No `kagent.dev` or `ate.dev` CRDs.
  - Neither namespace found (1.0.x path). The `$KAGENT_NS` namespace and the Secrets you created in it stay.
  - From here until step 15, kagent is down. Plan a window.

**8. Install the CRDs**

- **Run:**

```bash
helm --kube-context "$KCTX" upgrade --install kagent-crds \
  oci://us-docker.pkg.dev/solo-public/kagent-enterprise-helm/charts/kagent-enterprise-crds \
  --version "$KAGENT_ENT_VERSION" \
  --namespace "$KAGENT_NS" --create-namespace --wait
helm --kube-context "$KCTX" upgrade --install substrate-crds \
  oci://us-docker.pkg.dev/solo-public/enterprise-substrate-helm/substrate-crds \
  --version "$SUBSTRATE_VERSION" \
  --namespace ate-system --create-namespace --wait
```

- **See:**
  - Both releases `deployed`. `install.sh` later upgrades them in place with the same chart.
  - CRDs such as `agents.api.kagent.dev` and `enterprisekagentrbacpolicies.kagent-enterprise.solo.io`.

**9. Create the identity pools and the API server authentication**

- **Run:**

```bash
curl -fsSL -o kubectl-ate \
  "https://github.com/kagent-dev/substrate/releases/download/v${KUBECTL_ATE_VERSION}/kubectl-ate-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
chmod +x kubectl-ate && sudo mv kubectl-ate /usr/local/bin/

kubectl config current-context    # kubectl ate uses the current context
kubectl --context "$KCTX" create namespace podcertificate-controller-system --dry-run=client -o yaml \
  | kubectl --context "$KCTX" apply -f -
for pool in service-dns-ca-pool postgres-ca-pool pod-identity-ca-pool; do
  kubectl ate admin make-ca-pool --ca-id=1 --name="$pool" --secret-namespace=podcertificate-controller-system
done
kubectl ate admin make-jwt-pool --key-id=1 --name=actor-id-jwt-pool --secret-namespace=ate-system
kubectl ate admin make-ca-pool --ca-id=1 --name=actor-id-ca-pool --secret-namespace=ate-system
kubectl ate admin make-ca-pool --ca-id=1 --name=egress-mitm-ca-pool --secret-namespace=ate-system --key-type=ECDSAP256

actor_id_ca_root="$(kubectl --context "$KCTX" get secret actor-id-ca-pool -n ate-system \
  -o jsonpath='{.data.pool}' | base64 --decode \
  | jq -r '.CAs[0].RootCertificateDER' | base64 --decode \
  | openssl x509 -inform der -outform pem)"
kubectl --context "$KCTX" create secret generic actor-id-ca-certs -n ate-system \
  --from-literal=ca.crt="${actor_id_ca_root}"

k8s_issuer="$(kubectl --context "$KCTX" get --raw /.well-known/openid-configuration | jq -r .issuer)"
case "$k8s_issuer" in
  https://kubernetes.default.svc*)   # in-cluster issuer
    kubectl --context "$KCTX" create configmap ate-api-authentication -n ate-system \
      --from-literal=authentication.yaml="jwtProviders:
- name: kubernetes
  issuer: ${k8s_issuer}
  audiences: [api.ate-system.svc]
  certificateAuthorityFile: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
  discoveryTokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token
" ;;
  *)                                 # external issuer, such as EKS
    kubectl --context "$KCTX" create configmap ate-api-authentication -n ate-system \
      --from-literal=authentication.yaml="jwtProviders:
- name: kubernetes
  issuer: ${k8s_issuer}
  audiences: [api.ate-system.svc]
" ;;
esac
```

- **See:**
  - Six pool Secrets created. `make-ca-pool` and `make-jwt-pool` fail if the Secret already exists; to rotate a pool, delete its Secret and run the command again.
  - `secret/actor-id-ca-certs created` and `configmap/ate-api-authentication created`.
  - A wrong issuer is accepted here and fails later as `token issuer ... not trusted` on every `kubectl ate` call.
  - These Secrets hold private keys. Never commit them; no chart creates them.

**10. Create the compatibility mode trust material**

- **Run:**

```bash
cd "$KAGENT_WORK_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout ate-ca-tls.key -out ate-ca-tls.crt \
  -subj '/CN=ate-ca.podcertificate-controller-system.svc' \
  -addext 'subjectAltName=DNS:ate-ca.podcertificate-controller-system.svc,DNS:ate-ca.podcertificate-controller-system.svc.cluster.local'
kubectl --context "$KCTX" create secret tls ate-ca-server-tls -n podcertificate-controller-system \
  --cert=ate-ca-tls.crt --key=ate-ca-tls.key

for pool in pod-identity-ca-pool service-dns-ca-pool; do
  kubectl --context "$KCTX" get secret "${pool}" -n podcertificate-controller-system \
    -o jsonpath='{.data.pool}' | base64 --decode \
    | jq -r '.CAs[0].RootCertificateDER' | base64 --decode \
    | openssl x509 -inform der -outform pem > "${pool}.pem"
done

for ns in podcertificate-controller-system ate-system "$KAGENT_NS"; do
  kubectl --context "$KCTX" create configmap ate-ca-server-ca -n "${ns}" --from-file=ca.crt=ate-ca-tls.crt
  kubectl --context "$KCTX" create configmap ate-ca-podidentity-trust -n "${ns}" --from-file=trust-bundle.pem=pod-identity-ca-pool.pem
  kubectl --context "$KCTX" create configmap ate-ca-servicedns-trust -n "${ns}" --from-file=trust-bundle.pem=service-dns-ca-pool.pem
done
rm -f ate-ca-tls.key
cd -
```

- **See:**
  - One Secret and nine ConfigMaps (three in each namespace).
  - The self-signed issuer certificate suits a POC. For production, issue it from your own CA.
  - No controller recreates or syncs these. You own them for the life of the install, and must rotate them before they expire (the certificate above lasts 365 days).

**11. Create the Secrets and the namespace label**

- **Run:**

```bash
# Licenses: printf is a shell builtin, so keys never appear in the process list.
printf '%s' "$KAGENT_LICENSE_KEY" | kubectl --context "$KCTX" create secret generic enterprise-kagent-license \
  -n "$KAGENT_NS" --from-file=enterprise-kagent-license-key=/dev/stdin
printf '%s' "$AGENTGATEWAY_LICENSE_KEY" | kubectl --context "$KCTX" create secret generic enterprise-agentgateway-license \
  -n ate-system --from-file=enterprise-agentgateway-license-key=/dev/stdin

# Database connection strings (password logins). apply replaces any leftover Secret of the same name.
mksecret() { # <namespace> <name> <key> <value>
  printf '%s' "$4" | kubectl --context "$KCTX" create secret generic "$2" -n "$1" \
    --from-file="$3"=/dev/stdin --dry-run=client -o yaml | kubectl --context "$KCTX" apply -f -
}
mksecret "$KAGENT_NS" kagent-postgres-owner     ownerConnectionString \
  "postgres://kagent_owner_user:${KAGENT_OWNER_PASSWORD}@${POSTGRES_HOST}:5432/kagent${POSTGRES_OPTIONS}"
mksecret "$KAGENT_NS" kagent-postgres-readwrite readWriteConnectionString \
  "postgres://kagent_readwrite_user:${KAGENT_READWRITE_PASSWORD}@${POSTGRES_HOST}:5432/kagent${POSTGRES_OPTIONS}"
mksecret ate-system substrate-postgres-owner     ownerConnectionString \
  "postgres://substrate_owner_user:${SUBSTRATE_OWNER_PASSWORD}@${POSTGRES_HOST}:5432/substrate${POSTGRES_OPTIONS}"
mksecret ate-system substrate-postgres-readwrite readWriteConnectionString \
  "postgres://substrate_readwrite_user:${SUBSTRATE_READWRITE_PASSWORD}@${POSTGRES_HOST}:5432/substrate${POSTGRES_OPTIONS}"

# Bundled snapshot store credentials (the substrate chart defaults, for evaluation only).
kubectl --context "$KCTX" create secret generic kagent-rustfs-credentials -n ate-system \
  --from-literal=AWS_ACCESS_KEY_ID=rustfsadmin --from-literal=AWS_SECRET_ACCESS_KEY=rustfsadmin

# Let the controller reach the Agent Substrate API server.
kubectl --context "$KCTX" label namespace "$KAGENT_NS" ate.dev/api-access=true --overwrite
```

- **See:**
  - Two license Secrets, four connection Secrets, one store Secret, `namespace/kagent labeled`.
  - Without the label, the controller fails at start with `context deadline exceeded`.
  - Agent Substrate cannot mount a private CA file in this release, so its connection strings use `sslmode=require`, not `verify-full`.

**12. Run the exported install**

- **Run:**

```bash
kubectl config current-context    # install.sh uses the current context
export KAGENT_LICENSE_KEY AGENTGATEWAY_LICENSE_KEY OPENAI_API_KEY
sh "$KAGENT_WORK_DIR/kagent-install/install.sh"
helm --kube-context "$KCTX" list -A --filter 'kagent|substrate'
```

- **See:**
  - The releases install in the fixed order: `kagent-crds`, `substrate-crds`, `substrate-podcert`, `substrate-atelet` (the script waits for the `atelet` DaemonSet), `substrate`, `kagent`.
  - All six releases `deployed`.
  - The license values passed by the script are not used, because both charts read the license Secrets (`createSecret: false`). The model key is stored by the chart in the `kagent-openai` Secret.
  - From now on, manage these releases with Helm or Argo CD (part 03). Do not run `kagent install` against this cluster again: it re-applies the CLI config and overwrites changes.

**13. Verify the installation**

- **Run:**

```bash
kubectl --context "$KCTX" get pods -n ate-system
kubectl --context "$KCTX" get pods -n "$KAGENT_NS"
kubectl --context "$KCTX" logs -n "$KAGENT_NS" deployment/kagent-controller -c controller | grep "SOLO LICENSE"
kubectl --context "$KCTX" logs -n "$KAGENT_NS" deployment/kagent-controller -c controller | grep "connected to enterprise Postgres"
kubectl --context "$KCTX" logs -n ate-system deployment/ate-api-server -c ate-api-server | grep "PostgreSQL migrations"
kubectl --context "$KCTX" get workerpools -n "$KAGENT_NS"
kubectl --context "$KCTX" get harnesses -n "$KAGENT_NS"
kubectl --context "$KCTX" get podcertificaterequests -A
```

- **See:**
  - `ate-system` pods `Running`, each with one extra container (the `ate-ca-agent` sidecar of compatibility mode).
  - `kagent-controller` at `3/3` (controller, bundled identity provider, sidecar), `kagent-ui` and ClickHouse `Running`. One controller restart during the first install is expected.
  - `"state":"Licensed"`.
  - `connected to enterprise Postgres` and `PostgreSQL migrations ready`.
  - WorkerPool `kagent-default` with `READY 1` and `SANDBOXCONFIG gvisor-default`.
  - Harnesses `claude-default`, `codex-default`, `kagent-default`.
  - `the server doesn't have a resource type "podcertificaterequests"`: compatibility mode is in use.

**14. Re-create your resources**

Pick the subsection for your kagent line. Both start by recreating the Secrets your ModelConfigs use, from the names in `$BACKUP_DIR/kagent-secret-names.txt`, the same way you created them originally (or from `$BACKUP_DIR/secrets/`).

**14a. From 1.0.x: re-apply the exported objects**

- **Run:**

```bash
OUT="$KAGENT_WORK_DIR/restore"; mkdir -p "$OUT"
for kind in modelproviderconfigs modelconfigs remotemcpservers egresspolicies sandboxtemplates harnesses agenttemplates agents; do
  f="$BACKUP_DIR/clean/${kind}.api.kagent.dev.yaml"
  [ -f "$f" ] || continue
  # Drop objects that the old chart created (the Enterprise chart creates its own defaults).
  yq 'del(.items[] | select(.metadata.annotations["meta.helm.sh/release-name"] != null))' "$f" > "$OUT/${kind}.yaml"
done
for f in "$OUT"/*.yaml; do kubectl --context "$KCTX" apply --dry-run=server -f "$f"; done
yq '.items[] | .metadata.namespace + "/" + .metadata.name + "  pool=" + (.spec.substrate.workerPoolRef.name // "") + "  image=" + (.spec.workload.image // "")' "$OUT/harnesses.yaml"
kubectl --context "$KCTX" get harness kagent-default -n "$KAGENT_NS" -o jsonpath='{.spec.workload.image}{"\n"}'
```

- **See:**
  - The server dry run accepts every file. The schemas match, so no field errors.
  - Each of your Harnesses, its WorkerPool and its runtime image. Point `workerPoolRef` at `kagent-default` (or a pool you create), and compare `workload.image` with the Enterprise `kagent-default` Harness. Use the Enterprise image unless you built your own.
- **Run:**

```bash
for kind in modelproviderconfigs modelconfigs remotemcpservers egresspolicies sandboxtemplates harnesses agenttemplates agents; do
  [ -f "$OUT/${kind}.yaml" ] && kubectl --context "$KCTX" apply -f "$OUT/${kind}.yaml"
done
```

- **See:**
  - Objects created in dependency order: models and MCP servers first, then Harnesses and templates, then Agents.

**14b. From 0.10.x: convert, then rewrite agents**

- Field changes from `kagent.dev/v1alpha2` to `api.kagent.dev/v1alpha3`, from the "Upgrade from 0.5.x" doc:

| v1alpha2 | v1alpha3 |
|---|---|
| ModelConfig `apiKeyPassthrough` | `tokenPassthrough` (same behavior) |
| ModelConfig `openAI.tokenExchange`, `tls.caCertSecretRef`, `tls.caCertSecretKey`, `tls.disableSystemCAs` | Removed. The API server rejects them as unknown fields. |
| Agent `spec.description` | AgentTemplate `spec.description` |
| Agent `spec.declarative.systemMessage` / `systemMessageFrom` | AgentTemplate `spec.systemPrompt` / `systemPromptFrom` (a ConfigMap `name` and `key`) |
| Agent `spec.declarative.promptTemplate` | AgentTemplate `spec.promptTemplate` |
| Agent `spec.declarative.modelConfig: <name>` | AgentTemplate `spec.modelConfig: {name: <name>}` |
| Agent `spec.declarative.tools` (`type: McpServer` or `type: Agent`) | AgentTemplate `spec.tools`: each binding has an `mcp` block or a `subAgent` block, no `type` |
| Agent `spec.declarative.memory` | Harness `spec.kagent.memory` |
| Agent `spec.declarative.deployment`, `runtime` | Harness `spec.workload` and `spec.substrate`. Agents no longer run as Deployments. |
| Agent `spec.type: BYO`, `spec.byo` | A Harness with the `byo` runtime (part 09) |
| `a2aConfig`, `stream`, `executeCodeBlocks`, `shareTools`, `context`, `iconUrl`, `version` | None. A2A is always on at `/agents/{namespace}/{name}`. |

- **Run (ModelConfig, ModelProviderConfig, RemoteMCPServer):**

```bash
OUT="$KAGENT_WORK_DIR/restore"; mkdir -p "$OUT"
ls "$BACKUP_DIR"/clean/*.yaml | grep '\.kagent\.dev\.yaml$' | grep -v '\.api\.kagent\.dev\.yaml$' \
  | xargs yq -o json '.' \
  | jq -s '{apiVersion: "v1", kind: "List",
            items: [.[].items[]? | select(.metadata.annotations["meta.helm.sh/release-name"] == null)]}' \
  | yq -P '.' > "$OUT/kagent-0x-resources.yaml"

yq '.items |= map(select(.kind == "ModelConfig" or .kind == "ModelProviderConfig" or .kind == "RemoteMCPServer"))
  | del(.items[] | select(.kind == "RemoteMCPServer" and .metadata.name == "kagent-grafana-mcp"))
  | .items[].apiVersion = "api.kagent.dev/v1alpha3"
  | del(.items[].status, .items[].metadata.resourceVersion, .items[].metadata.uid, .items[].metadata.creationTimestamp, .items[].metadata.generation, .items[].metadata.managedFields, .items[].metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])
  | (.items[] | select(.kind == "ModelConfig" and has("spec") and (.spec | has("apiKeyPassthrough"))) | .spec) |= (.tokenPassthrough = .apiKeyPassthrough | del(.apiKeyPassthrough))
  | del(.items[] | select(.kind == "ModelConfig") | .spec.openAI.tokenExchange)' \
  "$OUT/kagent-0x-resources.yaml" > "$OUT/kagent-converted-resources.yaml"

for ns in $(yq '.items[].metadata.namespace' "$OUT/kagent-converted-resources.yaml" | sort -u); do
  kubectl --context "$KCTX" create namespace "$ns" --dry-run=client -o yaml | kubectl --context "$KCTX" apply -f -
done
kubectl --context "$KCTX" apply --dry-run=server -f "$OUT/kagent-converted-resources.yaml"
kubectl --context "$KCTX" apply -f "$OUT/kagent-converted-resources.yaml"
```

- **See:**
  - One merged file of your own `kagent.dev` objects. Objects the old chart created (its default ModelConfig and sample agents) are left out; the Enterprise chart creates its own `default-model-config`.
  - The conversion is the documented `yq` recipe. A server dry-run error such as `unknown field "spec.tls.caCertSecretRef"` names a field to remove by hand.
  - Objects created. A RemoteMCPServer that pointed at a tool server the old chart ran (for example the bundled tool server) has no backend now. Remove it or deploy that server yourself.
- **Run (Agents):**

```bash
KAGENT_HARNESS="$KAGENT_HARNESS" yq --from-file manifests/02-agents-0x-to-v1alpha3.yq \
  "$OUT/kagent-0x-resources.yaml" > "$OUT/agents-v1alpha3.yaml"

# Agents the helper does not convert: review and write these by hand.
yq '.items[] | select(.kind == "Agent")
    | select(.spec.type == "BYO" or .spec.declarative.memory != null or .spec.declarative.deployment != null
             or (((.spec.declarative.tools // []) | map(select(.type != "McpServer")) | length) > 0))
    | .metadata.namespace + "/" + .metadata.name' "$OUT/kagent-0x-resources.yaml"

kubectl --context "$KCTX" apply --dry-run=server -f "$OUT/agents-v1alpha3.yaml"
kubectl --context "$KCTX" apply -f "$OUT/agents-v1alpha3.yaml"
```

- **See:**
  - One AgentTemplate and one Agent per declarative agent, each Agent pointing at the `$KAGENT_HARNESS` Harness.
  - A list of agents that need manual work: BYO agents (part 09), sub-agent tools (`subAgent` bindings need a `name`, `description` and `templateRef`), memory, custom deployment settings.
  - A per-tool `requireApproval` list becomes a second binding with `requireApproval: true`, because v1alpha3 sets approval per binding.
  - The helper [`02-agents-0x-to-v1alpha3.yq`](../manifests/02-agents-0x-to-v1alpha3.yq) was written for this guide and follows the doc's field map. Review its output before you apply it.
  - A Harness is namespace-local. Agents outside `$KAGENT_NS` need a Harness in their own namespace (see Notes).

**15. Verify agents and one chat over A2A**

- **Run:**

```bash
kubectl --context "$KCTX" get agents.api.kagent.dev -A
envsubst '${KAGENT_NS}' < manifests/02-smoke-agent.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" wait agents.api.kagent.dev/poc-smoke -n "$KAGENT_NS" --for=condition=Ready --timeout=10m

kubectl --context "$KCTX" port-forward -n "$KAGENT_NS" svc/kagent-controller 8083:8083 &
kagent auth login --user-type admin
export SESSION_ID=$(kagent agent session create --agent poc-smoke -n "$KAGENT_NS" -o json | jq -r '.session.id')
kagent agent invoke -n "$KAGENT_NS" --session "$SESSION_ID" --task "Reply with the single word: ready"
```

- **See:**
  - Every Agent with `READY True`. For one that is not, `kubectl --context "$KCTX" describe agents.api.kagent.dev <name> -n <ns>`: a `ResolvedRefs` condition names the missing Harness, template, ModelConfig or WorkerPool.
  - `condition met` for `poc-smoke`. The first Ready takes longer: a Worker builds the agent's golden snapshot.
  - The login warns that the bundled identity provider has no real authentication. Part 04 replaces it with Entra ID. Until then, keep the UI and API private.
  - The agent answers `ready`. `kagent agent invoke` sends the task through the A2A API, so this proves the path from the API to the Actor and on to the model.
  - Stop the port-forward with `kill %1`.

## Check

- **Run:**

```bash
helm --kube-context "$KCTX" list -A --filter 'kagent|substrate'
kubectl --context "$KCTX" get agents.api.kagent.dev -A
kubectl --context "$KCTX" get workerpools -A
```

- **See:**
  - Six Enterprise releases `deployed`, with chart versions `kagent-enterprise-2026.11.2` and `substrate-1.1.0-alpha1-7354c972`.
  - Every migrated Agent `READY True`, plus `poc-smoke`.
  - The chat in step 15 answered.
  - `kagent-install/` and `config/` are committed to Git.

## Roll back

- Enterprise and open source kagent cannot run side by side, so roll back is a reinstall in the other direction. Keep the part 00 backup until the POC ends.
- **Run:**

```bash
kubectl config current-context
kagent uninstall          # the Enterprise CLI: removes the six releases, the CRDs, ate-system and podcertificate-controller-system
```

- Your PostgreSQL databases stay (the CLI only removes a database it deployed). Drop them by hand if you do not want them.
- **Back to 0.10.x:** reinstall the open source charts at the version from part 00 with the saved values, then re-apply the exported objects:

```bash
helm --kube-context "$KCTX" upgrade -i kagent-crds oci://ghcr.io/kagent-dev/kagent/helm/kagent-crds \
  -n "$KAGENT_NS" --version "<0.10.x version from part 00>"
helm --kube-context "$KCTX" upgrade -i kagent oci://ghcr.io/kagent-dev/kagent/helm/kagent \
  -n "$KAGENT_NS" --version "<0.10.x version from part 00>" \
  -f "$BACKUP_DIR/helm/${KAGENT_NS}_kagent.user-values.yaml"
for f in "$BACKUP_DIR"/clean/*.kagent.dev.yaml; do
  case "$f" in *.api.kagent.dev.yaml) continue ;; esac
  kubectl --context "$KCTX" apply -f "$f"
done
```

- **Back to 1.0.x:** reinstall open source kagent the way you installed it (open source `kagent install`, or Helm with the saved values), then apply the files in `$BACKUP_DIR/clean/*.api.kagent.dev.yaml`.
- **Database:** if kagent used an external database before, restore it from `$BACKUP_DIR/secrets/kagent-db.dump` with `pg_restore` only if the old database was changed or dropped.

## Notes

- **Proven in Solo CI (kind, open source 1.0.1 to Enterprise 2026.11.2):** the Enterprise installer refuses to install over the open source release with `install does not upgrade a release from other charts in place: run \`kagent uninstall\` first`; uninstalling removes the kagent CRDs and every Agent with them (the namespace and your Secrets stay); the exported Agent, AgentTemplate, ModelConfig and RemoteMCPServer re-apply unchanged and the Agent becomes Ready.
- **It is also a Substrate upgrade:** the open source 1.0.1 CLI installs Substrate 1.0.0; Enterprise 2026.11.2 brings Substrate `1.1.0-alpha1-7354c972`.
- **Harnesses are not exported** (the chart owns them). Both editions ship `kagent-default`. An Agent on `claude-default` or `codex-default` needs a ModelConfig with that provider, or it stays not Ready (`Compatible=False`).
- **One license key worked for kagent, Substrate and agentgateway** in Solo's test. Your trial may issue separate keys; use the ones in your license email.

- **History does not move.** Conversations, sessions and traces stay in the old database. Enterprise cannot read it and does not copy it. Tell users before the window.
- **Native mode on EKS.** Native credential mode needs Kubernetes 1.37 or later with the ClusterTrustBundle and PodCertificateRequest APIs served and projected. _Unverified:_ whether EKS will serve them. This part uses compatibility mode, which works from 1.34.
- **gVisor on EKS nodes.** The docs do not describe a RuntimeClass setup: the `atelet` DaemonSet downloads gVisor itself and needs host paths (`/dev`, `/var/lib/ate`, kubelet plugin directories). _Unverified:_ Amazon Linux 2023, Bottlerocket and arm64 nodes. Check `kubectl --context "$KCTX" get pods -n ate-system -l app.kubernetes.io/name=atelet` early, and test on the node type you will use. If your cluster enforces Pod Security admission on new namespaces, check that it admits `atelet` (_Unverified_).
- **kubectl-ate binary.** The docs download `kubectl-ate` from the upstream project, and note an open question about using that binary with the Enterprise build below Kubernetes 1.37. If a `make-ca-pool` call fails on your cluster, stop and contact Solo.
- **No context flag.** `kagent`, `kubectl ate` and `install.sh` use the current kubeconfig context. Steps 1, 7, 9 and 12 print it before anything changes. `kubectl` refuses flags placed before a plugin name, so `kubectl ate` cannot take `--context` there.
- **CLI values merge.** The export merges the values files from `02-kagent-cli-config.yaml` with values the CLI generates. Which wins on a conflict is not documented (_Unverified_), so step 5 checks the result with `grep`.
- **The CLI and compatibility mode.** The docs say compatibility mode needs the Helm install. This part uses the CLI only to export Helm commands and values (`--dry-run`), adds the compatibility values in the input files, and does the non-Helm steps by hand (steps 8 to 11), as the export's own README describes for a new cluster.
- **Production PostgreSQL on RDS.** Password logins are used here. AWS IAM authentication through IRSA or EKS Pod Identity is supported by both charts (see the PostgreSQL guide); _Unverified:_ its use together with compatibility mode. Certificate logins need the default credential mode.
- **ClickHouse.** The bundled ClickHouse stores traces in an `emptyDir` volume: a pod restart loses them, and retention is unlimited unless you set it. Add persistent storage or bring your own ClickHouse before relying on traces (part 11).
- **Snapshot store.** The bundled RustFS store has one server, default credentials and no backups. For production use your own S3 bucket. Changing the store later deletes every snapshot in it.
- **Agents outside the kagent namespace.** `spec.harnessRef` is namespace-local, and the Substrate credential provider only lets the `$KAGENT_NS` atespace read Secrets in `$KAGENT_NS` (`credentialProvider.namespacePolicies` in `02-values-substrate.yaml`). Agents in other namespaces need their own Harness and a matching policy entry. _Unverified:_ that setup. The simplest POC keeps agents in `$KAGENT_NS`.
- **Runtime image of 1.0.x Harnesses.** _Unverified:_ running an open source runtime image on Enterprise. Step 14a compares images so you can switch to the Enterprise one.
- **Two agentgateways.** Agent Substrate deploys its own Solo Enterprise agentgateway in `ate-system`, separate from your gateway from part 01. _Unverified:_ their coexistence on one cluster. They use different namespaces and their own license Secrets.
- **Another model provider.** Set `defaultModelProvider` in `02-kagent-cli-config.yaml` (OpenAI, Anthropic, AzureOpenAI, Ollama, Gemini, GeminiVertexAI, AnthropicVertexAI, Bedrock) and export that provider's key variable instead of `OPENAI_API_KEY`. Part 08 sends model traffic through your gateway.
- **The model key in Helm.** `install.sh` passes the model key to the chart, which writes it to the `kagent-openai` Secret; Helm also keeps it in its release Secret. Restrict who can read Secrets in `$KAGENT_NS`. Part 03 moves the key to a Secret you manage.

## References

- [Install Solo Enterprise for kagent](https://docs.solo.io/kagent/latest/setup/installation/)
- [System requirements](https://docs.solo.io/kagent/latest/about/system-requirements/)
- [Export the installation to Helm](https://docs.solo.io/kagent/latest/operations/export-to-helm/)
- [Upgrade from 0.5.x](https://docs.solo.io/kagent/latest/operations/upgrade-from-0x/)
- [PostgreSQL](https://docs.solo.io/kagent/latest/setup/databases/postgres/)
- [ClickHouse](https://docs.solo.io/kagent/latest/setup/databases/clickhouse/)
- [Licensing](https://docs.solo.io/kagent/latest/setup/licensing/)
- [Operational considerations](https://docs.solo.io/kagent/latest/operations/operational-considerations/)
- [Uninstall](https://docs.solo.io/kagent/latest/operations/uninstall/)
- [Your first agent](https://docs.solo.io/kagent/latest/get-started/your-first-agent/)
- [Agent harness](https://docs.solo.io/kagent/latest/agents/agent-harness/)
- Release versions: [Versions](https://docs.solo.io/kagent/latest/reference/versions/)
