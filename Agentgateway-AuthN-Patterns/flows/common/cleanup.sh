#!/usr/bin/env bash
# Remove everything the flow examples created: stops their port-forwards and deletes the kind cluster
# agw-authn. Touches no other cluster.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
pf_stop_all
pkill -f "port-forward.*--context $KCTX" 2>/dev/null || true
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind delete cluster --name "$CLUSTER"
else
  echo "no cluster $CLUSTER"
fi
