#!/usr/bin/env bash
# Flow 19 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT
command -v openssl >/dev/null || die "openssl not found"

step "1. Base: cluster, agentgateway"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "2. Test certificates and their Secrets"
C="$WORK/certs"; "$HERE/certs.sh" "$C" >/dev/null || die "certificates failed"
K create namespace flow-19 --dry-run=client -o yaml | K apply -f - >/dev/null
K -n flow-19 create secret tls nginx-server-cert --cert="$C/server.pem" --key="$C/server-key.pem" --dry-run=client -o yaml | K apply -f -
K -n flow-19 create secret generic nginx-client-ca --from-file=ca.crt="$C/ca.pem" --dry-run=client -o yaml | K apply -f -
K -n flow-19 create secret tls gateway-client-cert --cert="$C/client.pem" --key="$C/client-key.pem" --dry-run=client -o yaml | K apply -f -

step "3. Backend that requires a client certificate, and the route"
K apply -f "$HERE/backend.yaml"
K -n flow-19 rollout status deploy/nginx-mtls --timeout=180s
wait_route flow-19 flow-19

step "4. TLS to the backend without a client certificate"
K apply -f "$HERE/tls-only.yaml"
wait_policy flow-19 flow-19-backend-tls
expect_code "backend refuses the gateway without a client certificate (400)" 400 "$GW_URL/flow-19/"

step "5. TLS with the gateway's client certificate"
K apply -f "$HERE/mtls.yaml"
wait_policy flow-19 flow-19-backend-tls
expect_code "backend accepts the gateway's certificate (200)" 200 "$GW_URL/flow-19/"
expect_match "backend names the gateway's certificate" "CN=agentgateway-client" "$(curl -s "$GW_URL/flow-19/")"

finish
