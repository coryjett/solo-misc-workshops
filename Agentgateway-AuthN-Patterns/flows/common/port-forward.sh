#!/usr/bin/env bash
# Keep the example port-forwards open in this terminal (Ctrl-C stops them):
#   localhost:8888  the shared Gateway agw
#   localhost:8080  Keycloak (only when it is installed)
# Each one restarts itself when the pod behind it restarts.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
trap 'pf_stop_all; exit 0' INT TERM
pf_gateway && echo "Gateway:  $GW_URL"
if K get ns keycloak >/dev/null 2>&1; then pf_keycloak && echo "Keycloak: $KC_LOCAL"; fi
echo "Port-forwards running. Ctrl-C to stop."
while true; do sleep 3600; done
