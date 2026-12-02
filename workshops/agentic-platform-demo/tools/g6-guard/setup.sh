#!/usr/bin/env bash
# G6 setup: build the guard image if needed, import it into the kind node, apply gateway/46-guardrail-webhook.yaml.
# Idempotent. Re-applying also resets the guard's rules (ConfigMap g6-guard-rules) to their defaults.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/../.." && pwd)"
. "$DIR/env.sh" >/dev/null 2>&1
K="kubectl --context $KCTX"
IMG=agw-demo-g6-guard:1
docker image inspect "$IMG" >/dev/null 2>&1 || docker build -q -t "$IMG" "$DIR/tools/g6-guard" >/dev/null
if ! docker exec "${CLUSTER}-control-plane" ctr -n k8s.io images ls -q | grep -q "$IMG"; then
  docker save "$IMG" | docker exec -i "${CLUSTER}-control-plane" ctr -n k8s.io images import --all-platforms - >/dev/null
fi
envsubst '${TOOLS_NS} ${OIDC_ISSUER} ${KC_REALM}' < "$DIR/gateway/46-guardrail-webhook.yaml" | $K apply -f - >/dev/null
$K -n agentgateway-system scale deploy/g6-guard --replicas=1 >/dev/null
$K -n agentgateway-system rollout status deploy/g6-guard --timeout=120s >/dev/null
sleep 3   # first rules load (the guard polls every 2s)
echo "g6-guard ready: $($K -n agentgateway-system get pod -l app=g6-guard -o jsonpath='{.items[0].status.phase}'), route $GW_URL/guard/mcp"
