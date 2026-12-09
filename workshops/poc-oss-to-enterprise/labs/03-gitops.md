# 03 · Run it from Git (Argo CD)

Put the agentgateway and kagent installs, and their configuration, in a Git repository that Argo CD applies in order, so every change is a reviewed pull request.

**Time:** 90 min · **Proves:** Repeatable, reviewable installs and changes

## Goal

- One Git folder holds the Helm values from parts 01 and 02 and the gateway and kagent configuration.
- Argo CD applies it with an app of apps, in sync waves: CRDs, then control planes, then configuration.
- No license key or credential is stored in Git.
- Success: every Application is `Synced` and `Healthy`, the part 01 request check still prints `SAME`, and a change made by pull request reaches the cluster.

## Before you start

- Parts 01 and 02 done. You have `$BACKUP_DIR` (part 00) and `$KAGENT_WORK_DIR/kagent-install` (part 02).
- Argo CD installed in the cluster, with access to your Git repository. Argo CD multi-source Applications (`spec.sources`) are used for Helm charts with values from Git.
- A Git repository with branch protection on the branch Argo CD reads, and required reviews.
- `source env.sh`, then add these variables (new in this part):

```bash
export ARGOCD_NS="argocd"
export GITOPS_REPO_URL="https://git.example.internal/platform/agentic-platform.git"
export GITOPS_REVISION="main"
export GITOPS_ROOT="clusters/poc"                       # folder inside the repo
export GITOPS_CHECKOUT="$HOME/src/agentic-platform"      # local clone of the repo
export WORKSHOP_DIR="$PWD"                               # set this while in the walkthrough folder
# Only if you use External Secrets Operator:
export SECRET_STORE="<cluster-secret-store>"
export AGW_LICENSE_REMOTE_KEY="<path of the agentgateway license in your secret manager>"
export KAGENT_LICENSE_REMOTE_KEY="<path of the kagent license in your secret manager>"
```

### Layout

```text
${GITOPS_ROOT}/
  apps/                       child Applications (from manifests/03-apps/)
  bootstrap/                  ExternalSecrets and other non-secret objects the charts need first
  values/agentgateway/        enterprise-agentgateway.yaml (from part 01)
  values/kagent/              kagent-crds, substrate-crds, substrate-podcert, substrate-atelet, substrate, kagent (part 02 export)
  config/gateway/             Gateways, routes, policies, backends
  config/kagent/              ModelConfigs, RemoteMCPServers, Harnesses, AgentTemplates, Agents, RBAC policies
```

| Wave | Application | Chart or path | Namespace |
|---|---|---|---|
| -1 | `bootstrap` | `bootstrap/` | as in the files |
| 0 | `enterprise-agentgateway-crds` | `enterprise-agentgateway-crds` `v2026.11.1` | `$AGW_ENT_NS` |
| 0 | `kagent-crds` | `kagent-enterprise-crds` `2026.11.2` | `$KAGENT_NS` |
| 0 | `substrate-crds` | `substrate-crds` `1.1.0-alpha1-7354c972` | `ate-system` |
| 1 | `enterprise-agentgateway` | `enterprise-agentgateway` | `$AGW_ENT_NS` |
| 1 | `substrate-podcert` | `substrate-podcert` | `podcertificate-controller-system` |
| 2 | `substrate-atelet` | `substrate-atelet` | `ate-system` |
| 3 | `substrate` | `substrate` | `ate-system` |
| 4 | `kagent` | `kagent-enterprise` | `$KAGENT_NS` |
| 5 | `gateway-config` | `config/gateway` | as in the files |
| 5 | `kagent-config` | `config/kagent` | as in the files |

- The kagent and Substrate waves follow the documented install order: CRDs, pod certificate controller, `atelet`, Substrate, kagent.
- Each Helm Application sets `releaseName` to the release name from parts 01 and 02, so Argo CD renders objects with the same names. The Substrate releases must be named `substrate-atelet` and `substrate`.

## Steps

**1. Copy the values into the repository**

- **Run:**

```bash
cd "$GITOPS_CHECKOUT"
mkdir -p "$GITOPS_ROOT"/{apps,bootstrap,values/agentgateway,values/kagent,config/gateway,config/kagent}
cp "$WORKSHOP_DIR"/manifests/01-enterprise-agentgateway-values.yaml "$GITOPS_ROOT/values/agentgateway/enterprise-agentgateway.yaml"
cp "$KAGENT_WORK_DIR"/kagent-install/values/*.yaml "$GITOPS_ROOT/values/kagent/"

# Argo CD does not run install.sh, so remove the ${...} placeholders the export left for it.
for f in "$GITOPS_ROOT"/values/kagent/*.yaml; do
  yq -i 'del(.global.licensing.licenseKey) | del(.providers[].apiKey)' "$f"
done
grep -rn '\${' "$GITOPS_ROOT/values" || echo "no placeholders"
grep -rn 'createSecret' "$GITOPS_ROOT/values"
```

- **See:**
  - `no placeholders`.
  - `createSecret: false` for agentgateway, kagent and Substrate: each chart reads a license Secret that is not in Git.
  - Without `providers.<provider>.apiKey`, the kagent chart no longer renders the `kagent-openai` Secret. The default ModelConfig still reads that Secret. The one from part 02 stays in the cluster; from now on you create and rotate it outside Git (step 2).

**2. Keep secrets out of Git**

- These objects hold keys and are never committed: the two license Secrets, the database connection Secrets, the model provider Secret, the snapshot store Secret, and the Agent Substrate CA and JWT pool Secrets.
- **If you run External Secrets Operator**, manage the license Secrets with it, and put the same pattern in place for the other credentials:
- **Run:**

```bash
envsubst '${AGW_ENT_NS} ${KAGENT_NS} ${SECRET_STORE} ${AGW_LICENSE_REMOTE_KEY} ${KAGENT_LICENSE_REMOTE_KEY}' \
  < "$WORKSHOP_DIR"/manifests/03-external-secret-licenses.yaml > "$GITOPS_ROOT/bootstrap/external-secret-licenses.yaml"
kubectl --context "$KCTX" apply --dry-run=server -f "$GITOPS_ROOT/bootstrap/external-secret-licenses.yaml"
```

- **See:**
  - Three `ExternalSecret` objects accepted: the agentgateway license in `$AGW_ENT_NS` and in `ate-system` (Agent Substrate reads it there), and the kagent license in `$KAGENT_NS`.
  - Check the `apiVersion` in [`03-external-secret-licenses.yaml`](../manifests/03-external-secret-licenses.yaml) against your operator release.
  - The license Secrets from parts 01 and 02 already exist. _Unverified:_ taking over an existing Secret with `creationPolicy: Owner`. Try it in a test namespace first, or delete the hand-made Secret right before the first sync.
- **If you do not**, keep creating them out of band with the commands in part 01 step 3 and part 02 step 11 (Sealed Secrets or your own pipeline work too). Write those commands into a bootstrap runbook next to the repository.
- The CA and JWT pools (part 02 step 9) contain private keys and are created once by `kubectl ate`. They stay a bootstrap step in every case. The trust ConfigMaps (part 02 step 10) hold only public certificates; you may commit them to `bootstrap/` if you want Git to record them.

**3. Commit the gateway and kagent configuration**

- **Run:**

```bash
CLEAN='.items[]
  | select(.metadata.annotations["meta.helm.sh/release-name"] == null)
  | select(.metadata.ownerReferences == null)
  | del(.status, .metadata.managedFields, .metadata.resourceVersion, .metadata.uid,
        .metadata.creationTimestamp, .metadata.generation,
        .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])
  | split_doc'

for res in gateways.gateway.networking.k8s.io httproutes.gateway.networking.k8s.io grpcroutes.gateway.networking.k8s.io \
           referencegrants.gateway.networking.k8s.io \
           agentgatewaybackends.agentgateway.dev agentgatewaypolicies.agentgateway.dev agentgatewayparameters.agentgateway.dev \
           enterpriseagentgatewaypolicies.enterpriseagentgateway.solo.io enterpriseagentgatewaybackends.enterpriseagentgateway.solo.io; do
  kubectl --context "$KCTX" get "$res" -A -o yaml | yq -P "$CLEAN" > "$GITOPS_ROOT/config/gateway/${res}.yaml"
done

for res in modelproviderconfigs modelconfigs remotemcpservers egresspolicies harnesses agenttemplates agents; do
  kubectl --context "$KCTX" get "${res}.api.kagent.dev" -A -o yaml | yq -P "$CLEAN" > "$GITOPS_ROOT/config/kagent/${res}.yaml"
done
find "$GITOPS_ROOT/config" -size 0 -delete
ls "$GITOPS_ROOT/config/gateway" "$GITOPS_ROOT/config/kagent"
```

- **See:**
  - One multi-document file per kind, with no `status` and no server-set metadata.
  - Objects that a Helm chart created (the default Harnesses and `default-model-config`) and objects owned by a controller are left out. They belong to the `kagent` Application.
  - GatewayClasses are not exported: the Enterprise controller manages them.
  - Review these files as code. They are now the source of truth for your routes, policies and agents.

**4. Render the Applications and commit**

- **Run:**

```bash
for f in "$WORKSHOP_DIR"/manifests/03-apps/*.yaml; do
  envsubst '${ARGOCD_NS} ${GITOPS_REPO_URL} ${GITOPS_REVISION} ${GITOPS_ROOT} ${AGW_ENT_NS} ${AGW_ENT_VERSION} ${KAGENT_NS} ${KAGENT_ENT_VERSION} ${SUBSTRATE_VERSION}' \
    < "$f" > "$GITOPS_ROOT/apps/$(basename "$f")"
done
grep -n 'valueFiles' -A1 "$GITOPS_ROOT/apps/04-kagent.yaml"
git add "$GITOPS_ROOT" && git commit -m "Add agentgateway and kagent Enterprise (Argo CD)" && git push
```

- **See:**
  - `- $values/clusters/poc/values/kagent/kagent.yaml`. `$values` stays literal: it is Argo CD's reference to the Git source named `values`. That is why `envsubst` gets an explicit variable list.
  - Every Helm Application has `ServerSideApply=true`. The `enterpriseagentgatewaypolicies` (about 335 KB) and `enterpriseagentgatewaybackends` (about 300 KB) CRDs are larger than the 256 KB annotation that client-side apply writes, so client-side apply fails on them.
  - CRD Applications have `prune: false`. Deleting a CRD deletes every object of that kind.
  - The example Applications are in [`manifests/03-apps/`](../manifests/03-apps/).
  - Open this commit as a pull request if your branch is protected. Approval of that pull request is the approval of the install.

**5. Prepare Argo CD**

- **Run:**

```bash
# Let the root app wait for each wave to be Healthy (Argo CD setting, see Notes).
kubectl --context "$KCTX" -n "$ARGOCD_NS" patch configmap argocd-cm --type merge \
  --patch-file "$WORKSHOP_DIR"/manifests/03-argocd-application-health.yaml

# Register the three public OCI chart registries (no credentials needed).
for repo in enterprise-agentgateway/charts kagent-enterprise-helm/charts enterprise-substrate-helm; do
  name="solo-$(echo "$repo" | cut -d/ -f1)"
  kubectl --context "$KCTX" -n "$ARGOCD_NS" apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: ${name}
  labels:
    argocd.argoproj.io/secret-type: repository
stringData:
  type: helm
  name: ${name}
  url: us-docker.pkg.dev/solo-public/${repo}
  enableOCI: "true"
EOF
done
```

- **See:**
  - `configmap/argocd-cm patched`.
  - Three repository Secrets created. Your Git repository must be registered too, the way your Argo CD already does it.

**6. Create the root Application**

- **Run:**

```bash
envsubst '${ARGOCD_NS} ${GITOPS_REPO_URL} ${GITOPS_REVISION} ${GITOPS_ROOT}' \
  < "$WORKSHOP_DIR"/manifests/03-root-app.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" get applications -n "$ARGOCD_NS" -w
```

- **See:**
  - `agentic-platform` creates the eleven child Applications.
  - Wave -1 (`bootstrap`) syncs first, then the CRDs (0), the control planes (1 to 4) and the configuration (5). Each wave waits until the one before is `Healthy`.
  - The charts are already installed by Helm (parts 01 and 02). Argo CD renders the same objects under the same names and takes them over. Watch pod ages: a restart means the rendered output differs from what Helm installed (see Notes).
  - Stop the watch with Ctrl+C when every line shows `Synced` and `Healthy`.

**7. Decide who may change kagent objects outside Git**

- The kagent UI and API also write Harness, AgentTemplate and EgressPolicy objects. With `selfHeal: true`, Argo CD reverts any UI change to an object that is in Git. Objects created only in the UI are not tracked by Argo CD and stay outside Git.
- Pick one rule and write it down:
  - **Git only (recommended for the POC):** give users `view` access in kagent, and only the Git pipeline changes objects. See the policies in part 04 (`manifests/04-kagent-rbac.yaml`).
  - **UI for some objects:** leave those objects out of `config/kagent/`, or add an `ignoreDifferences` entry for the exact fields people may edit (the commented example in [`05-kagent-config.yaml`](../manifests/03-apps/05-kagent-config.yaml)).
- **Warning:** while no `EnterpriseKagentRBACPolicy` exists, every signed-in user can reach the catalog resources. The **first** policy ends that open access for everyone, administrators included. A policy that fails validation still counts. Merge the administrator policy (`manage` on `kagent:*`) before or in the same pull request as any team policy, and give it an earlier sync wave:

```yaml
metadata:
  annotations:
    argocd.argoproj.io/sync-wave: "-1"   # inside the kagent-config Application: admin policy first
```

- **Run:**

```bash
kubectl --context "$KCTX" get enterprisekagentrbacpolicies.kagent-enterprise.solo.io -A
```

- **See:**
  - The policies that exist today. None means open access for every signed-in user.

**8. Make one change by pull request**

- **Run:**

```bash
cd "$GITOPS_CHECKOUT"
git checkout -b poc-change-1
# Example: change the system prompt of the smoke agent from part 02.
yq -i '(select(.kind == "AgentTemplate" and .metadata.name == "poc-smoke") | .spec.systemPrompt) = "You are a concise assistant for the POC team."' \
  "$GITOPS_ROOT/config/kagent/agenttemplates.yaml"
git commit -am "poc-smoke: new system prompt" && git push -u origin poc-change-1
# Open the pull request, get it reviewed and merged, then:
kubectl --context "$KCTX" get applications kagent-config -n "$ARGOCD_NS" -o jsonpath='{.status.sync.revision}{"  "}{.status.sync.status}{"\n"}'
kubectl --context "$KCTX" get agenttemplates.api.kagent.dev poc-smoke -n "$KAGENT_NS" -o jsonpath='{.spec.systemPrompt}{"\n"}'
```

- **See:**
  - The Application reports the merge commit and `Synced`.
  - The cluster shows the new prompt.
  - The review on the pull request is the approval. kagent has no agent publish or approval workflow of its own; at run time it only offers per-tool `requireApproval`.

## Check

- **Run:**

```bash
kubectl --context "$KCTX" get applications -n "$ARGOCD_NS"
bash "$WORKSHOP_DIR"/manifests/01-check-requests.sh | diff "$BACKUP_DIR/check-before.txt" - && echo "SAME"   # needs the part 01 variables
kubectl --context "$KCTX" get agents.api.kagent.dev -A
git -C "$GITOPS_CHECKOUT" grep -nE 'license|apiKey|password' -- "$GITOPS_ROOT" || echo "no secrets in Git"
```

- **See:**
  - All twelve Applications (the root and eleven children) `Synced` and `Healthy`.
  - `SAME`: the gateway answers as before the migration.
  - Every Agent `READY True`.
  - `no secrets in Git` (or only key names such as `createSecret` and `secretName`, never values).

## Roll back

- **A bad change:** revert the commit in Git. Argo CD applies the previous state. That is the normal roll back from now on.
- **Stop Argo CD from managing the stack:** the example Applications have no `resources-finalizer.argocd.argoproj.io` finalizer, so deleting an Application leaves its objects running.

```bash
kubectl --context "$KCTX" -n "$ARGOCD_NS" get applications \
  -o custom-columns=NAME:.metadata.name,FINALIZERS:.metadata.finalizers
kubectl --context "$KCTX" -n "$ARGOCD_NS" delete application agentic-platform
kubectl --context "$KCTX" -n "$ARGOCD_NS" get applications -o name \
  | xargs -n1 kubectl --context "$KCTX" -n "$ARGOCD_NS" delete
```

- **See:** `FINALIZERS <none>` for every Application before you delete. If one shows `resources-finalizer.argocd.argoproj.io`, remove the finalizer first, or Argo CD deletes everything that Application manages, including CRDs and every object of those kinds.
- The objects stay in the cluster. Helm can manage them again with the values in Git; the part 01 and 02 commands still apply.

## Notes

- **Argo CD sync waves across Applications.** Argo CD does not assess child Application health by default, so waves would not wait. [`03-argocd-application-health.yaml`](../manifests/03-argocd-application-health.yaml) is the health check from the Argo CD documentation that turns it back on. _Unverified_ with this stack.
- **OCI charts in Argo CD.** The agentgateway Argo CD doc uses the registry path without `oci://` as `repoURL`. Whether your Argo CD version also needs the `enableOCI` repository Secret from step 5 depends on that version; it is harmless if not needed.
- **License in the agentgateway Argo CD doc.** The doc passes `licensing.licenseKey` as a Helm parameter of the Application. That puts the key in the Application object. This part uses the license Secret instead.
- **Argo CD taking over the Helm installs.** Argo CD runs `helm template` and applies the result; it does not use the Helm release records. _Unverified:_ adopting the releases installed by Helm in parts 01 and 02. The Helm release records stay in the cluster; after the takeover, do not run `helm upgrade` or `install.sh` on these releases. Later parts that show `helm upgrade` mean: put those values in the release's values file in Git.
- **kagent and Agent Substrate from Argo CD.** _Unverified._ The charts have no Helm hooks, but they contain plain Jobs (the ClickHouse keeper auth Job and the Substrate object store bucket Job). Kubernetes does not allow changes to a Job's pod template, so a chart change to such a Job can fail to apply until the old Job is deleted.
- **CRDs.** Both products ship CRDs as separate charts. The kagent CRDs are in the chart's `templates/`, so `skipCrds` does not leave them out.
- **Upgrades.** Change chart versions in Git in the documented upgrade order, not all at once. An Agent Substrate patch upgrade is a multi-step rollout; follow the kagent upgrade doc and land one pull request per step.
- **Drift from defaults.** If a config object shows `OutOfSync` right after a sync, the API server or a controller sets a default on that field. Add an `ignoreDifferences` entry for that field only.
- **Bootstrap that stays outside Git:** the Agent Substrate CA and JWT pools, the `actor-id-ca-certs` Secret, the `ate-api-authentication` ConfigMap, the compatibility mode issuer certificate and trust ConfigMaps (part 02 steps 9 and 10), the database connection Secrets, and the license and model Secrets unless External Secrets creates them.

## References

- [Install with Argo CD (agentgateway)](https://docs.solo.io/agentgateway/kubernetes/2026.11.1/documentation/install/argocd/)
- [Export the installation to Helm (kagent)](https://docs.solo.io/kagent/latest/operations/export-to-helm/)
- [Install Solo Enterprise for kagent](https://docs.solo.io/kagent/latest/setup/installation/)
- [Control access to resources (kagent)](https://docs.solo.io/kagent/latest/security/policies/)
- [Upgrade Solo Enterprise for kagent](https://docs.solo.io/kagent/latest/operations/upgrade/)
- [Licensing (kagent)](https://docs.solo.io/kagent/latest/setup/licensing/)
- Argo CD documentation: sync waves, multi-source Applications, resource health
