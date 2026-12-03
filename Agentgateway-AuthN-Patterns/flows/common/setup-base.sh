#!/usr/bin/env bash
# The shared base for every flow example, on a local kind cluster named agw-authn:
#   - kind cluster (created if missing)
#   - Gateway API CRDs and Solo Enterprise for agentgateway (CRDs, controller), license from a file
#   - the shared Gateway "agw" (HTTP, port 8080 in the cluster)
#   - optional: Keycloak with realm "agw", the built-in STS, the identity service, extra Helm values
#
# Usage: setup-base.sh [--keycloak] [--sts] [--identity] [--values <file>]...
# Needs: kind, kubectl, helm, curl, jq, python3, and the license key in AGENTGATEWAY_LICENSE_KEY.
# Idempotent: run it again with other options to add a component. Helm values are rebuilt from the
# options each time, so pass every option the flow needs.
set -uo pipefail
. "$(dirname "$0")/lib.sh"

WANT_KC=0 WANT_STS=0 WANT_ID=0 VALUES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --keycloak) WANT_KC=1 ;;
    --sts) WANT_STS=1; WANT_KC=1 ;;
    --identity) WANT_ID=1; WANT_KC=1 ;;
    --values) VALUES+=("$2"); shift ;;
    *) die "unknown option $1" ;;
  esac
  shift
done

LICENSE="${AGENTGATEWAY_LICENSE_KEY:-${SOLO_LICENSE_KEY:-}}"
[ -n "$LICENSE" ] || die "set AGENTGATEWAY_LICENSE_KEY to your Solo Enterprise for agentgateway license key"
for t in kind kubectl helm curl jq python3; do command -v "$t" >/dev/null || die "$t not found"; done

step "Cluster $CLUSTER"
if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --image "$KIND_NODE_IMAGE" --wait 120s || die "kind create cluster failed"
fi
K wait --for=condition=Ready node --all --timeout=180s >/dev/null || die "node not ready"

step "Gateway API CRDs $GATEWAY_API_VERSION (experimental channel)"
K apply --server-side --force-conflicts -f \
  "https://github.com/kubernetes-sigs/gateway-api/releases/download/${GATEWAY_API_VERSION}/experimental-install.yaml" >/dev/null \
  || die "Gateway API CRDs failed"

if [ "$WANT_KC" = 1 ]; then
  step "Keycloak (realm agw)"
  K create namespace keycloak --dry-run=client -o yaml | K apply -f - >/dev/null
  K -n keycloak create configmap keycloak-realm --from-file=realm-agw.json="$COMMON_DIR/manifests/realm-agw.json" \
    --dry-run=client -o yaml | K apply -f - >/dev/null
  K apply -f "$COMMON_DIR/manifests/keycloak.yaml" >/dev/null
fi

if [ "$WANT_STS" = 1 ] || [ "$WANT_ID" = 1 ]; then
  # The STS and the identity service fetch Keycloak's keys at start and back off when Keycloak is not up yet,
  # so wait for Keycloak first.
  step "Waiting for Keycloak (before the STS starts)"
  K -n keycloak rollout status deploy/keycloak --timeout=600s || die "Keycloak not ready"
fi

step "Solo Enterprise for agentgateway $AGW_VERSION"
CRD_ARGS=()
[ "$WANT_ID" = 1 ] && CRD_ARGS+=(--set installIdentityConfigCRD=true)
H upgrade -i enterprise-agentgateway-crds "$AGW_CHARTS/enterprise-agentgateway-crds" \
  -n agentgateway-system --create-namespace --version "$AGW_VERSION" "${CRD_ARGS[@]}" --wait >/dev/null \
  || die "CRD chart failed"

VALUE_ARGS=()
[ "$WANT_STS" = 1 ] && VALUE_ARGS+=(-f "$COMMON_DIR/values/sts.yaml")
[ "$WANT_ID" = 1 ] && VALUE_ARGS+=(-f "$COMMON_DIR/values/identity.yaml")
for v in "${VALUES[@]+"${VALUES[@]}"}"; do VALUE_ARGS+=(-f "$v"); done
# The license goes in from a file: never on the command line, never in a log.
umask 077; printf '%s' "$LICENSE" > "$WORK/license"
H upgrade -i enterprise-agentgateway "$AGW_CHARTS/enterprise-agentgateway" \
  -n agentgateway-system --version "$AGW_VERSION" \
  --set-file licensing.licenseKey="$WORK/license" "${VALUE_ARGS[@]+"${VALUE_ARGS[@]}"}" --wait --timeout 12m >/dev/null
rc=$?; rm -f "$WORK/license"; [ $rc -eq 0 ] || die "agentgateway chart failed"
K -n agentgateway-system rollout status deploy/enterprise-agentgateway --timeout=300s || die "controller not ready"
K wait --for=condition=Accepted gatewayclass/enterprise-agentgateway --timeout=180s >/dev/null || die "GatewayClass not accepted"

step "Shared Gateway agw"
K apply -f "$COMMON_DIR/manifests/gateway.yaml" >/dev/null
K -n agentgateway-system wait --for=condition=Programmed gateway/agw --timeout=300s >/dev/null || die "Gateway agw not programmed"
# The controller can report the Gateway programmed a moment before it creates the proxy Deployment.
for i in $(seq 1 90); do K -n agentgateway-system get deploy/agw >/dev/null 2>&1 && break; sleep 2; done
K -n agentgateway-system rollout status deploy/agw --timeout=300s >/dev/null || die "proxy agw not ready"

if [ "$WANT_KC" = 1 ]; then
  step "Waiting for Keycloak"
  K -n keycloak rollout status deploy/keycloak --timeout=600s || die "Keycloak not ready"
fi
echo "BASE-READY"
