#!/usr/bin/env bash
# Flow mTLS example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT
command -v openssl >/dev/null || die "openssl not found"

step "1. Base: cluster, agentgateway"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"

step "2. Test certificates"
C="$WORK/certs"; "$HERE/certs.sh" "$C" >/dev/null || die "certificates failed"

step "3. Server certificate Secret and client CA ConfigMap"
K -n agentgateway-system create secret tls flow-mtls-server --cert="$C/server.pem" --key="$C/server-key.pem" \
  --dry-run=client -o yaml | K apply -f -
K -n agentgateway-system create configmap flow-mtls-ca --from-file=ca.crt="$C/ca.pem" --dry-run=client -o yaml | K apply -f -

step "4. Echo backend, mTLS Gateway and route"
apply_echo flow-mtls
K apply -f "$HERE/flow.yaml"
K -n agentgateway-system wait --for=condition=Programmed gateway/flow-mtls --timeout=300s && pass "gateway flow-mtls programmed" || fail "gateway flow-mtls programmed" "$(K -n agentgateway-system get gateway flow-mtls -o jsonpath='{.status}')"
K -n agentgateway-system rollout status deploy/flow-mtls --timeout=300s
wait_route flow-mtls flow-mtls
pf mtls agentgateway-system svc/flow-mtls 8443:8443

U=https://localhost:8443/hello
step "5. Client certificate from the trusted CA"
expect_code "trusted client certificate (200)" 200 --cacert "$C/ca.pem" --cert "$C/client.pem" --key "$C/client-key.pem" "$U"

step "6. No client certificate, then one from another CA"
code_nocert="$(curl -s -o /dev/null -w '%{http_code}' -m 10 --cacert "$C/ca.pem" "$U")"
expect_eq "no client certificate: handshake refused (000)" 000 "$code_nocert"
code_rogue="$(curl -s -o /dev/null -w '%{http_code}' -m 10 --cacert "$C/ca.pem" --cert "$C/rogue-client.pem" --key "$C/rogue-client-key.pem" "$U")"
expect_eq "untrusted client certificate: handshake refused (000)" 000 "$code_rogue"

finish
