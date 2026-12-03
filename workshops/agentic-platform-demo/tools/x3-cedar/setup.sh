#!/usr/bin/env bash
# X3 setup: build the Cedar decision service image if needed (scripts/02-tools.sh normally has), import it into
# the kind node, load tools/x3-cedar/policy.cedar into ConfigMap x3-cedar-policy, apply gateway/53-cedar.yaml.
# Idempotent. Re-running also resets the policy to tools/x3-cedar/policy.cedar.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/../.." && pwd)"
. "$DIR/env.sh" >/dev/null 2>&1
K="kubectl --context $KCTX"
IMG=agw-demo-x3-cedar:1
if ! docker exec "${CLUSTER}-control-plane" ctr -n k8s.io images ls -q | grep -q "$IMG"; then
  docker image inspect "$IMG" >/dev/null 2>&1 || docker build -q -t "$IMG" "$DIR/tools/x3-cedar" >/dev/null
  docker save "$IMG" | docker exec -i "${CLUSTER}-control-plane" ctr -n k8s.io images import --all-platforms - >/dev/null
fi
$K -n agentgateway-system create configmap x3-cedar-policy --from-file=policy.cedar="$DIR/tools/x3-cedar/policy.cedar" \
  --dry-run=client -o yaml | $K apply -f - >/dev/null
envsubst '${TOOLS_NS} ${OIDC_ISSUER}' < "$DIR/gateway/53-cedar.yaml" | $K apply -f - >/dev/null
$K -n agentgateway-system scale deploy/x3-cedar --replicas=1 >/dev/null
$K -n agentgateway-system rollout restart deploy/x3-cedar >/dev/null
$K -n agentgateway-system rollout status deploy/x3-cedar --timeout=120s >/dev/null
echo "x3-cedar ready: $($K -n agentgateway-system get deploy x3-cedar -o jsonpath='{.status.readyReplicas}') replica(s), route $GW_URL/cedar/mcp"
