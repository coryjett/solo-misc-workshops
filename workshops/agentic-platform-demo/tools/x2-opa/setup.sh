#!/usr/bin/env bash
# X2 setup: pull the stock OPA image (envoy ext_authz plugin) if needed, import it into the kind node,
# apply gateway/48-ext-authz.yaml. Idempotent. Re-applying also resets the policy (ConfigMap x2-opa-policy).
set -euo pipefail
DIR="$(cd "$(dirname "$0")/../.." && pwd)"
. "$DIR/env.sh" >/dev/null 2>&1
K="kubectl --context $KCTX"
IMG=openpolicyagent/opa:1.10.1-envoy-static
docker image inspect "$IMG" >/dev/null 2>&1 || docker pull -q "$IMG" >/dev/null
if ! docker exec "${CLUSTER}-control-plane" ctr -n k8s.io images ls -q | grep -q "$IMG"; then
  docker save "$IMG" | docker exec -i "${CLUSTER}-control-plane" ctr -n k8s.io images import - >/dev/null
fi
envsubst '${TOOLS_NS} ${OIDC_ISSUER}' < "$DIR/gateway/48-ext-authz.yaml" | $K apply -f - >/dev/null
$K -n agentgateway-system scale deploy/x2-opa --replicas=1 >/dev/null
$K -n agentgateway-system rollout restart deploy/x2-opa >/dev/null
$K -n agentgateway-system rollout status deploy/x2-opa --timeout=120s >/dev/null
echo "x2-opa ready: $($K -n agentgateway-system get deploy x2-opa -o jsonpath='{.status.readyReplicas}') replica(s), route $GW_URL/pdp/mcp"
