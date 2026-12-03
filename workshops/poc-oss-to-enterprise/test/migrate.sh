#!/usr/bin/env bash
# End-to-end test of the open source to Enterprise migration path, for CI only (a fresh GitHub runner).
# Never run it on a laptop: it creates a kind cluster and installs two control planes.
#   PHASE=agw     agentgateway OSS v1.8.1 to Enterprise, the documented migration (CRD handover,
#                 Enterprise control plane beside OSS, cutover A canary, cutover B in place with a
#                 measured interruption, OSS control plane removed), same checks at every stage.
#   PHASE=kagent  kagent OSS 1.0.x to Solo Enterprise for kagent: export, uninstall, install, re-apply.
#   PHASE=all     both, agentgateway first.
# Needs SOLO_LICENSE_KEY (both products) and OPENAI_API_KEY. Writes a markdown report to $REPORT.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$DIR/../../.." && pwd)"
: "${SOLO_LICENSE_KEY:?set SOLO_LICENSE_KEY}" "${OPENAI_API_KEY:?set OPENAI_API_KEY}"
PHASE="${PHASE:-all}"
OSS_AGW_VERSION="${OSS_AGW_VERSION:-v1.8.1}"
ENT_AGW_VERSION="${ENT_AGW_VERSION:-v2026.11.1}"
OSS_KAGENT_VERSION="${OSS_KAGENT_VERSION:-1.0.1}"
ENT_KAGENT_VERSION="${ENT_KAGENT_VERSION:-2026.11.2}"
GATEWAY_API_VERSION="${GATEWAY_API_VERSION:-v1.5.0}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.36.1}"
CLUSTER=poc-migrate KCTX=kind-poc-migrate
ENT_CHARTS=oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts
WORK="${RUNNER_TEMP:-/tmp}/poc-migrate"; rm -rf "$WORK"; mkdir -p "$WORK"; umask 077
REPORT="${REPORT:-$WORK/report.md}"
K() { kubectl --context "$KCTX" "$@"; }
H() { helm --kube-context "$KCTX" "$@"; }

# ---------- report helpers ----------
# Everything that reaches the log, the report, the step summary or an artifact goes through redact:
# the secret values (read from the environment, never from argv) become ***.
redact() {
  python3 -c '
import base64, binascii, json, os, re, sys
data = sys.stdin.read()
secrets = set()
for k in ("SOLO_LICENSE_KEY", "OPENAI_API_KEY"):
    v = os.environ.get(k, "").strip()
    if len(v) >= 8: secrets.add(v)          # a short or empty value would mask unrelated text
forms = set()
for v in secrets:
    forms.add(v); forms.add(json.dumps(v)[1:-1])               # raw and JSON-escaped
    for enc in (base64.b64encode, base64.urlsafe_b64encode):   # base64 at all three byte alignments
        for n in range(3):
            e = enc(b"\0" * n + v.encode()).decode().rstrip("=")
            forms.add(e[(4 * n + 2) // 3 + 1:-2] if n else e)  # drop characters that mix in neighbours
def scrub(m):                               # any base64 blob that decodes to text holding a secret
    t = m.group(0)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try: raw = dec(t + "=" * (-len(t) % 4)).decode("utf-8", "ignore")
        except (binascii.Error, ValueError): continue
        if any(v in raw for v in secrets): return "***"
    return t
data = re.sub(r"[A-Za-z0-9+/_-]{16,}={0,2}", scrub, data)
for f in sorted((f for f in forms if len(f) >= 8), key=len, reverse=True):
    data = data.replace(f, "***")
sys.stdout.write(data)'
}
: > "$WORK/checks"; : > "$WORK/notes"; fails=0
rec() {  # rec <check> <pass|FAIL|info> <detail>
  local d; d="$(printf '%s' "${3:-}" | redact | tr '\n|' ' /' | cut -c1-400)"
  printf '| %s | %s | %s |\n' "$1" "$2" "$d" >> "$WORK/checks"
  [ "$2" = FAIL ] && fails=$((fails+1)); echo ">>> [$2] $1: $d"
}
note() { printf '%s\n' "$*" | redact | tee -a "$WORK/notes" | sed 's/^/>>> NOTE: /'; }
step() {  # step <name> <cmd...>: run, record pass/FAIL with the last lines of output on failure
  local name="$1"; shift; echo "::group::$name"
  "$@" > "$WORK/step.raw" 2>&1; local rc=$?; redact < "$WORK/step.raw" > "$WORK/step.log"; rm -f "$WORK/step.raw"
  cat "$WORK/step.log"; echo "::endgroup::"
  if [ $rc -eq 0 ]; then rec "$name" pass ""; else rec "$name" FAIL "exit $rc: $(tail -5 "$WORK/step.log")"; fi
  return $rc
}
diagnose() {
  echo "::group::diagnostics ($1)"
  K get pods -A -o wide; K get gateway,gatewayclass -A 2>/dev/null
  for p in $(K get pods -A --no-headers 2>/dev/null | awk '$4!="Running" && $4!="Completed"{print $1"/"$2}'); do
    echo "--- $p"; K -n "${p%%/*}" describe pod "${p##*/}" | sed -n '/Conditions/,$p' | tail -25
  done
  K get events -A --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null | tail -40
  H list -A --all; echo "::endgroup::"
}

# ---------- cluster (kind, the Substrate API gates from the agentic demo's 00-cluster.sh) ----------
cluster() {
  cat <<EOF | kind create cluster --name "$CLUSTER" --image "$KIND_NODE_IMAGE" --config - || return 1
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
featureGates:
  ClusterTrustBundle: true
  ClusterTrustBundleProjection: true
  PodCertificateRequest: true
runtimeConfig:
  "certificates.k8s.io/v1beta1": "true"
kubeadmConfigPatches:
- |
  kind: KubeletConfiguration
  serializeImagePulls: false
  maxParallelImagePulls: 4
EOF
  K wait --for=condition=Ready node --all --timeout=180s &&
  # 4-CPU runners: shrink CPU requests so both control planes schedule (limits unchanged).
  K apply -f "$REPO/workshops/agentic-platform-demo/ci/small-cpu-requests.yaml" &&
  K apply --server-side -f "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml" >/dev/null
}
tools() {
  docker build -q -t poc-mcp:ci "$REPO/workshops/agentic-platform-demo/tools" &&
  kind load docker-image poc-mcp:ci --name "$CLUSTER" &&
  python3 "$DIR/lib/jwt.py" "$WORK" > "$WORK/jwks.min.json" &&
  K create namespace poc-tools --dry-run=client -o yaml | K apply -f - >/dev/null &&
  K -n poc-tools create configmap poc-test --from-file="$DIR/lib/mcp_check.py" --from-file="$DIR/lib/probe.py" \
    --from-file="$WORK/tokens.json" --dry-run=client -o yaml | K apply -f - >/dev/null &&
  K apply -f "$DIR/manifests/tools.yaml" &&
  K -n poc-tools rollout status deploy/inventory-mcp --timeout=180s &&
  K -n poc-tools wait --for=condition=Ready pod/client --timeout=120s
}
step "kind cluster $KIND_NODE_IMAGE + Gateway API $GATEWAY_API_VERSION" cluster || { diagnose cluster; }
step "MCP test server, client pod, test IdP keys" tools || diagnose tools

# =====================================================================================================
# Phase 1-2: agentgateway OSS to Enterprise
# =====================================================================================================
GW_URL=http://mcp-gw.agentgateway-system.svc.cluster.local:8080/mcp
CANARY_URL=http://mcp-gw-canary.agentgateway-system.svc.cluster.local:8080/mcp
check() { K -n poc-tools exec client -- python /t/mcp_check.py "$1" /t/tokens.json 2>&1 | tail -1; }
expect_ok() {  # the "before" expectations, independent of the product (proves the starting point works)
  python3 - "$1" <<'EOF'
import json, sys
r = json.loads(sys.argv[1]); bad = []
if r["no_token"] != 401: bad.append("no_token=%s" % r["no_token"])
if r["bad_signature"] != 401: bad.append("bad_signature=%s" % r["bad_signature"])
if not (isinstance(r["sales_tools"], list) and len(r["sales_tools"]) == 2): bad.append("sales_tools=%s" % r["sales_tools"])
if not (isinstance(r["eng_tools"], list) and len(r["eng_tools"]) == 1 and r["eng_tools"][0].endswith("check_stock")): bad.append("eng_tools=%s" % r["eng_tools"])
if r["sales_call_low_stock"] != "ok": bad.append("sales_call_low_stock=%s" % r["sales_call_low_stock"])
if r["eng_call_check_stock"] != "ok": bad.append("eng_call_check_stock=%s" % r["eng_call_check_stock"])
if not str(r["eng_call_low_stock"]).startswith("denied"): bad.append("eng_call_low_stock=%s" % r["eng_call_low_stock"])
print("; ".join(bad)); sys.exit(1 if bad else 0)
EOF
}
compare() {  # compare <label> <result-json>: same as before, field by field
  local diff; diff="$(python3 - "$BEFORE" "$2" <<'EOF'
import json, sys
try: a, b = json.loads(sys.argv[1]), json.loads(sys.argv[2])
except Exception: print("result is not JSON: " + sys.argv[2][:300]); sys.exit()
print("; ".join(f"{k}: before={a.get(k)} after={b.get(k)}" for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)))
EOF
)"
  if [ -z "$diff" ]; then rec "$1: same results as before" pass "$2"; else rec "$1: same results as before" FAIL "$diff"; fi
}
wait_check() {  # wait_check <url> <seconds>: poll until the checks pass; prints the last result
  local end=$((SECONDS+$2)) r
  while :; do r="$(check "$1")"; expect_ok "$r" >/dev/null 2>&1 && { echo "$r"; return 0; }
    [ $SECONDS -ge $end ] && { echo "$r"; return 1; }; sleep 3; done
}
probe_start() {  # in-cluster probe against the Gateway's own Service (what an LB-fronted client sees)
  K -n poc-tools delete pod probe --ignore-not-found --wait=true >/dev/null 2>&1
  K -n poc-tools run probe --image=poc-mcp:ci --image-pull-policy=Never --restart=Never \
    --overrides='{"spec":{"containers":[{"name":"probe","image":"poc-mcp:ci","imagePullPolicy":"Never","command":["python","/t/probe.py","'"$1"'","/t/tokens.json"],"volumeMounts":[{"name":"t","mountPath":"/t"}]}],"volumes":[{"name":"t","configMap":{"name":"poc-test"}}]}}' >/dev/null &&
  K -n poc-tools wait --for=condition=Ready pod/probe --timeout=60s >/dev/null
}

agw_oss_install() {
  H upgrade -i agentgateway-crds oci://cr.agentgateway.dev/charts/agentgateway-crds \
    -n agentgateway-system --create-namespace --version "$OSS_AGW_VERSION" --wait &&
  H upgrade -i agentgateway oci://cr.agentgateway.dev/charts/agentgateway \
    -n agentgateway-system --version "$OSS_AGW_VERSION" --wait --timeout 5m &&
  K wait --for=condition=Accepted gatewayclass/agentgateway --timeout=120s
}
agw_oss_config() {
  JWKS="$(cat "$WORK/jwks.min.json")" envsubst '${JWKS}' < "$DIR/manifests/agw-oss.yaml" | K apply -f - &&
  K -n agentgateway-system wait --for=condition=Programmed gateway/mcp-gw --timeout=180s &&
  K -n agentgateway-system rollout status deploy/mcp-gw --timeout=180s
}
# Step 1 of the doc: hand the shared agentgateway.dev CRDs to the Enterprise CRD release (exact loop).
crd_handover() {
  for crd in $(K get crd -o jsonpath='{range .items[?(@.spec.group=="agentgateway.dev")]}{.metadata.name}{"\n"}{end}'); do
    K annotate crd "$crd" meta.helm.sh/release-name=enterprise-agentgateway-crds \
      meta.helm.sh/release-namespace=agentgateway-enterprise-system --overwrite &&
    K label crd "$crd" app.kubernetes.io/managed-by=Helm --overwrite || return 1
  done
}
agw_ent_install() {
  printf '%s' "$SOLO_LICENSE_KEY" > "$WORK/license"
  H upgrade -i enterprise-agentgateway-crds "$ENT_CHARTS/enterprise-agentgateway-crds" \
    -n agentgateway-enterprise-system --create-namespace --version "$ENT_AGW_VERSION" --wait &&
  # The license goes in from a file, never on the command line or in the log.
  H upgrade -i enterprise-agentgateway "$ENT_CHARTS/enterprise-agentgateway" \
    -n agentgateway-enterprise-system --version "$ENT_AGW_VERSION" \
    --set-file licensing.licenseKey="$WORK/license" --wait --timeout 6m
  local rc=$?; rm -f "$WORK/license"; [ $rc -eq 0 ] || return $rc
  K wait --for=condition=Accepted gatewayclass/enterprise-agentgateway --timeout=180s &&
  K get gatewayclass && K -n agentgateway-enterprise-system get pods
}

canary_apply() {
  K apply -f "$DIR/manifests/agw-canary.yaml" &&
  K -n agentgateway-system wait --for=condition=Programmed gateway/mcp-gw-canary --timeout=240s
}
run_agw() {
  step "OSS agentgateway $OSS_AGW_VERSION installed (agentgateway-system)" agw_oss_install || { diagnose agw-oss; return 1; }
  step "OSS Gateway + MCP backend + HTTPRoute + JWT and MCP authz policies" agw_oss_config || { diagnose agw-oss-config; return 1; }
  BEFORE="$(wait_check "$GW_URL" 120)"; local r=$?
  echo "before: $BEFORE"
  if [ $r -eq 0 ]; then rec "before (OSS): 401 no token, 401 bad signature, per-group tools/list and tools/call" pass "$BEFORE"
  else rec "before (OSS): starting point works" FAIL "$(expect_ok "$BEFORE") :: $BEFORE"; diagnose before; return 1; fi
  K get crd -o jsonpath='{range .items[?(@.spec.group=="agentgateway.dev")]}{.metadata.name}{"\n"}{end}' > "$WORK/crds-before"

  step "CRD Helm ownership handover loop (documented)" crd_handover || return 1
  step "Enterprise agentgateway $ENT_AGW_VERSION in agentgateway-enterprise-system" agw_ent_install || { diagnose agw-ent; return 1; }
  local both; both="$(K get gatewayclass -o jsonpath='{range .items[*]}{.metadata.name}={.spec.controllerName}{" "}{end}')"
  rec "both GatewayClasses present" info "$both"
  local r1; r1="$(check "$GW_URL")"; compare "OSS proxy still serving with both control planes" "$r1"

  # ---- cutover A: canary Gateway on the Enterprise class, same route attached to both ----
  if [ "${SKIP_CANARY:-0}" != 1 ]; then
    if step "cutover A: canary Gateway (enterprise-agentgateway) + route on both" canary_apply; then
      local rc_; rc_="$(wait_check "$CANARY_URL" 180)"; compare "cutover A: canary (Enterprise proxy, OSS policies)" "$rc_"
      r1="$(check "$GW_URL")"; compare "cutover A: OSS Gateway unaffected" "$r1"
      rec "canary proxy objects" info "$(K -n agentgateway-system get deploy,svc -l gateway.networking.k8s.io/gateway-name=mcp-gw-canary --no-headers 2>&1 | awk '{print $1}' | tr '\n' ' ')"
    else diagnose canary; fi
  fi

  # ---- cutover B: patch gatewayClassName in place, probe the Service all the way through ----
  rec "before B: proxy objects for mcp-gw" info "$(K -n agentgateway-system get deploy,svc,pod -l gateway.networking.k8s.io/gateway-name=mcp-gw --no-headers 2>&1 | awk '{print $1}' | tr '\n' ' ')"
  if ! probe_start "$GW_URL"; then rec "probe pod" FAIL "did not start"; diagnose probe; fi
  sleep 5
  local t0; t0=$(date +%s%3N)
  if step "cutover B: patch gatewayClassName to enterprise-agentgateway" \
       kubectl --context "$KCTX" -n agentgateway-system patch gateway mcp-gw --type merge -p '{"spec":{"gatewayClassName":"enterprise-agentgateway"}}'; then
    # Wait for the Enterprise controller to take the Gateway and finish rolling the proxy, then keep
    # probing 20 s of steady state, so the probe window covers the whole handover.
    local end=$((SECONDS+300))
    until [ "$(K -n agentgateway-system get gateway mcp-gw -o jsonpath='{.status.conditions[?(@.type=="Programmed")].observedGeneration}')" = \
            "$(K -n agentgateway-system get gateway mcp-gw -o jsonpath='{.metadata.generation}')" ] || [ $SECONDS -ge $end ]; do sleep 1; done
    K -n agentgateway-system rollout status deploy/mcp-gw --timeout=300s
    local rb; rb="$(wait_check "$GW_URL" 300)"; local ok=$?; local t1; t1=$(date +%s%3N)
    rec "cutover B: time from patch until rollout done and checks pass" info "$(( (t1-t0)/1000 ))s"
    sleep 20
    K -n poc-tools logs probe > "$WORK/probe-B.log" 2>&1
    local gap; gap="$(PATCH_MS=$t0 python3 "$DIR/lib/gap.py" < "$WORK/probe-B.log")"
    INTERRUPTION_B="$gap"
    rec "cutover B: measured interruption (MCP initialize every 100 ms, in-cluster, via Service mcp-gw)" info "$gap"
    [ $ok -eq 0 ] || diagnose cutover-b
    compare "cutover B: in place (Enterprise proxy, OSS policies)" "$rb"
    rec "after B: Gateway status" info "$(K -n agentgateway-system get gateway mcp-gw -o jsonpath='{.spec.gatewayClassName} programmed={.status.conditions[?(@.type=="Programmed")].status} addr={.status.addresses[*].value}')"
    rec "after B: proxy objects for mcp-gw" info "$(K -n agentgateway-system get deploy,svc,pod -l gateway.networking.k8s.io/gateway-name=mcp-gw --no-headers 2>&1 | awk '{print $1}' | tr '\n' ' ')"
    K -n agentgateway-system get svc mcp-gw -o yaml > "$WORK/svc-after-B.yaml" 2>&1
  else diagnose cutover-b; fi
  K -n poc-tools delete pod probe --ignore-not-found >/dev/null 2>&1

  # ---- remove the OSS control plane, keep agentgateway-crds ----
  step "helm uninstall agentgateway (OSS control plane; agentgateway-crds kept)" \
    helm --kube-context "$KCTX" uninstall agentgateway -n agentgateway-system --wait
  sleep 10
  K get crd -o jsonpath='{range .items[?(@.spec.group=="agentgateway.dev")]}{.metadata.name}{"\n"}{end}' > "$WORK/crds-after"
  if diff -q "$WORK/crds-before" "$WORK/crds-after" >/dev/null; then rec "agentgateway.dev CRDs survive the OSS uninstall" pass "$(tr '\n' ' ' < "$WORK/crds-after")"
  else rec "agentgateway.dev CRDs survive the OSS uninstall" FAIL "before: $(tr '\n' ' ' < "$WORK/crds-before") after: $(tr '\n' ' ' < "$WORK/crds-after")"; fi
  rec "CRD ownership after migration" info "$(K get crd agentgatewaypolicies.agentgateway.dev -o jsonpath='{.metadata.annotations.meta\.helm\.sh/release-name}/{.metadata.annotations.meta\.helm\.sh/release-namespace}')"
  rec "Helm releases after migration" info "$(H list -A -o json | python3 -c 'import json,sys; print(" ".join(r["name"]+"@"+r["namespace"]+"="+r["chart"] for r in json.load(sys.stdin)))')"
  rec "GatewayClasses after OSS uninstall" info "$(K get gatewayclass --no-headers 2>&1 | awk '{print $1"="$3}' | tr '\n' ' ')"
  local ra; ra="$(wait_check "$GW_URL" 60)"; compare "after OSS uninstall: in-place Gateway" "$ra"
  if [ "${SKIP_CANARY:-0}" != 1 ]; then ra="$(wait_check "$CANARY_URL" 60)"; compare "after OSS uninstall: canary Gateway" "$ra"; fi
  # Re-apply the OSS policy kinds unchanged on Enterprise (what a GitOps sync would do).
  if JWKS="$(cat "$WORK/jwks.min.json")" envsubst '${JWKS}' < "$DIR/manifests/agw-oss.yaml" |
       sed 's/gatewayClassName: agentgateway$/gatewayClassName: enterprise-agentgateway/' | K apply -f - > "$WORK/reapply.log" 2>&1
  then rec "re-apply the OSS manifests (class renamed) on Enterprise" pass "$(tr '\n' ' ' < "$WORK/reapply.log")"
  else rec "re-apply the OSS manifests (class renamed) on Enterprise" FAIL "$(tail -3 "$WORK/reapply.log")"; fi
  rec "policy status after migration" info "$(K -n agentgateway-system get agentgatewaypolicy -o jsonpath='{range .items[*]}{.metadata.name}: {range .status.ancestors[*]}{.controllerName} {.conditions[?(@.type=="Accepted")].status}; {end}{end}')"
}

# =====================================================================================================
# Phase 3: kagent OSS 1.0.x to Solo Enterprise for kagent
# =====================================================================================================
cli() {  # cli <oss|ent>: download the kagent CLI and check its published sha256
  local which="$1" url want bin="$WORK/kagent-$1"
  if [ "$which" = oss ]; then url="https://github.com/kagent-dev/kagent/releases/download/v$OSS_KAGENT_VERSION/kagent-linux-amd64"
    want="${OSS_KAGENT_SHA256:-}"; [ "$OSS_KAGENT_VERSION" = 1.0.1 ] && want=f188182aaf445e5707ab8d3458f394fa30f875cc1786ec4f12a30b9fa0a8d77f
  else url="https://storage.googleapis.com/enterprise-kagent-binaries/v$ENT_KAGENT_VERSION/kagent-linux-amd64"
    want="${ENT_KAGENT_SHA256:-}"; [ "$ENT_KAGENT_VERSION" = 2026.11.2 ] && want=df07ce4e8f644ca4cb510ad1d1fa3775bd3a79dedc2ff0031eef607cb99c2feb; fi
  # The expected sha256 is pinned here per version (a sum fetched from the same host proves nothing).
  [ -n "$want" ] || { echo "no pinned sha256 for kagent-$which; set ${which^^}_KAGENT_SHA256"; return 1; }
  curl -sfLo "$bin" "$url" &&
  [ "$(sha256sum "$bin" | awk '{print $1}')" = "$want" ] || { echo "kagent-$which checksum mismatch"; rm -f "$bin"; return 1; }
  chmod +x "$bin" && "$bin" version 2>&1 | head -3
}
kagent_oss_install() {
  printf 'install:\n  defaultModelProvider: OpenAI\n' > "$WORK/kagent-oss.yaml"
  "$WORK/kagent-oss" --config "$WORK/kagent-oss.yaml" install
}
kagent_secret() {
  printf '%s' "$OPENAI_API_KEY" > "$WORK/openai"
  K create namespace kagent --dry-run=client -o yaml | K apply -f - >/dev/null
  K -n kagent create secret generic poc-openai --from-file=OPENAI_API_KEY="$WORK/openai" --dry-run=client -o yaml | K apply -f - >/dev/null
  local rc=$?; rm -f "$WORK/openai"; return $rc
}
kagent_apply() {
  # The kagent (ADK) runtime harness; the Claude/Codex harnesses reject an OpenAI ModelConfig.
  K -n kagent get harness -o name
  HARNESS="$(K -n kagent get harness -o name | sed 's|.*/||' | grep -x kagent-default || K -n kagent get harness -o name | sed 's|.*/||' | grep -m1 kagent)"
  [ -n "$HARNESS" ] || { echo "no Harness in namespace kagent"; return 1; }
  echo "harness: $HARNESS"; HARNESS="$HARNESS" envsubst '${HARNESS}' < "$DIR/manifests/kagent-oss.yaml" | K apply -f -
}
kagent_oss_objects() { kagent_secret && kagent_apply; }
agent_ready() { K -n kagent wait agent/poc-assistant --for=condition=Ready --timeout="${1:-300}s"; }
KINDS="agents.api.kagent.dev agenttemplates.api.kagent.dev harnesses.api.kagent.dev modelconfigs.api.kagent.dev modelproviderconfigs.api.kagent.dev remotemcpservers.api.kagent.dev egresspolicies.api.kagent.dev"
kagent_export() {  # every user-owned kagent object (not the chart's), cleaned for re-apply
  local out="$WORK/kagent-export.yaml"; : > "$out"
  for k in $KINDS; do
    K get "$k" -A -o yaml 2>/dev/null | yq '.items[] | select((.metadata.labels."app.kubernetes.io/managed-by" // "") != "Helm") |
      del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.generation,
          .metadata.managedFields, .metadata.ownerReferences, .metadata.finalizers,
          .metadata.annotations."kubectl.kubernetes.io/last-applied-configuration", .status) | split_doc' >> "$out" &&
    echo "---" >> "$out"
  done
  grep -E '^(kind|  name):' "$out"
  cp "$out" "${ARTIFACTS:-$WORK}/kagent-export.yaml" 2>/dev/null; true
}
kagent_ent_install() {
  printf 'install:\n  defaultModelProvider: OpenAI\n' > "$WORK/kagent-ent.yaml"
  KAGENT_LICENSE_KEY="$SOLO_LICENSE_KEY" AGENTGATEWAY_LICENSE_KEY="$SOLO_LICENSE_KEY" \
    "$WORK/kagent-ent" --config "$WORK/kagent-ent.yaml" install
}

run_kagent() {
  printf 'install:\n  defaultModelProvider: OpenAI\n' > "$WORK/kagent-ent.yaml"
  step "OSS kagent CLI v$OSS_KAGENT_VERSION (checksum verified)" cli oss || return 1
  step "Enterprise kagent CLI $ENT_KAGENT_VERSION (checksum verified)" cli ent || return 1
  K config use-context "$KCTX" >/dev/null   # the kagent CLI has no context flag; this is the CI cluster
  step "OSS kagent $OSS_KAGENT_VERSION: kagent install (Substrate, dev Postgres, kagent)" kagent_oss_install || { diagnose kagent-oss; return 1; }
  rec "OSS releases" info "$(H list -A -o json | python3 -c 'import json,sys; print(" ".join(r["name"]+"@"+r["namespace"]+"="+r["chart"] for r in json.load(sys.stdin)))')"
  rec "OSS kagent API versions" info "$(K get crd agents.api.kagent.dev -o jsonpath='{range .spec.versions[*]}{.name}(served={.served},storage={.storage}) {end}')"
  step "OSS: ModelConfig (gpt-4.1-mini) + RemoteMCPServer + AgentTemplate + Agent applied" kagent_oss_objects || { diagnose kagent-oss-apply; return 1; }
  rec "OSS harnesses" info "$(K -n kagent get harness --no-headers 2>&1 | awk '{print $1}' | tr '\n' ' ')"
  if step "OSS: Agent poc-assistant Ready" agent_ready 300; then :; else
    K -n kagent get agent poc-assistant -o yaml | yq '.status' ; diagnose agent-oss; fi

  # The Enterprise CLI should refuse to install over the OSS releases and change nothing.
  KAGENT_LICENSE_KEY="$SOLO_LICENSE_KEY" AGENTGATEWAY_LICENSE_KEY="$SOLO_LICENSE_KEY" \
    "$WORK/kagent-ent" --config "$WORK/kagent-ent.yaml" install > "$WORK/refuse.log" 2>&1 </dev/null &
  local pid=$!; ( sleep 120; kill $pid 2>/dev/null ) & wait $pid; local rc=$?
  redact < "$WORK/refuse.log" > "$WORK/refuse.red" && mv "$WORK/refuse.red" "$WORK/refuse.log"
  if [ $rc -ne 0 ] && grep -qi "uninstall" "$WORK/refuse.log"; then rec "Enterprise install refuses over OSS releases" pass "$(grep -i uninstall "$WORK/refuse.log" | head -2)"
  else rec "Enterprise install refuses over OSS releases" FAIL "exit $rc: $(tail -3 "$WORK/refuse.log")"; fi

  step "export kagent objects (kubectl get -o yaml + yq cleanup)" kagent_export
  step "OSS: kagent uninstall" "$WORK/kagent-oss" uninstall --delete-worker-pools || diagnose kagent-uninstall
  if K get crd agents.api.kagent.dev >/dev/null 2>&1; then
    rec "uninstall removed kagent CRDs (and with them every Agent)" info "CRD still present; agents: $(K -n kagent get agents --no-headers 2>&1 | wc -l)"
  else rec "uninstall removed kagent CRDs (and with them every Agent)" info "yes: agents.api.kagent.dev gone, so the export is required"; fi
  rec "namespace kagent kept, Secret poc-openai kept" info "$(K -n kagent get secret poc-openai --no-headers 2>&1 | awk '{print $1}')"

  step "Enterprise kagent $ENT_KAGENT_VERSION: kagent install (Substrate, dev Postgres, kagent)" kagent_ent_install || { diagnose kagent-ent; return 1; }
  rec "Enterprise releases" info "$(H list -A -o json | python3 -c 'import json,sys; print(" ".join(r["name"]+"@"+r["namespace"]+"="+r["chart"] for r in json.load(sys.stdin)))')"
  rec "Enterprise kagent API versions" info "$(K get crd agents.api.kagent.dev -o jsonpath='{range .spec.versions[*]}{.name}(served={.served},storage={.storage}) {end}')"
  K get pods -n kagent -o wide; K -n kagent logs deploy/kagent-controller --tail=200 2>/dev/null | grep -i licen | head -5 | sed 's/^/license log: /'
  kagent_secret
  if step "re-apply the exported objects on Enterprise" kubectl --context "$KCTX" apply -f "$WORK/kagent-export.yaml"; then
    if step "Enterprise: Agent poc-assistant Ready (re-applied from export)" agent_ready 300; then :; else
      K -n kagent get agent poc-assistant -o yaml | yq '.status'; diagnose agent-ent; fi
    rec "Enterprise: Agent status" info "$(K -n kagent get agent poc-assistant -o jsonpath='{range .status.conditions[*]}{.type}={.status}({.reason}) {end}')"
  else diagnose reapply; fi
}

case "$PHASE" in
  agw) run_agw ;;
  kagent) run_kagent ;;
  all) run_agw; RUN_KAGENT="${RUN_KAGENT:-1}"; [ "$RUN_KAGENT" = 1 ] && run_kagent ;;
esac
[ $fails -eq 0 ] || diagnose final

{
  case "$PHASE" in
    agw) echo "## agentgateway OSS $OSS_AGW_VERSION to Enterprise $ENT_AGW_VERSION" ;;
    kagent) echo "## kagent OSS $OSS_KAGENT_VERSION to Solo Enterprise for kagent $ENT_KAGENT_VERSION" ;;
    *) echo "## OSS to Enterprise migration" ;;
  esac
  echo; echo "kind node $KIND_NODE_IMAGE, Gateway API $GATEWAY_API_VERSION. Failures: $fails"
  [ -n "${INTERRUPTION_B:-}" ] && { echo; echo "**Cutover B interruption:** \`$INTERRUPTION_B\`"; }
  echo; echo "| Check | Result | Detail |"; echo "|---|---|---|"; cat "$WORK/checks"
  [ -s "$WORK/notes" ] && { echo; cat "$WORK/notes"; }
} > "$REPORT"
cat "$REPORT"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$REPORT" >> "$GITHUB_STEP_SUMMARY"
[ -n "${ARTIFACTS:-}" ] && { mkdir -p "$ARTIFACTS"; cp "$REPORT" "$WORK"/probe-*.log "$WORK"/svc-after-B.yaml "$ARTIFACTS/" 2>/dev/null; }
exit $(( fails > 0 ))
