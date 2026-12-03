#!/usr/bin/env bash
# Test certificates for backend mTLS, written to ./certs (or $1):
#   ca.pem / ca-key.pem          one CA for both sides
#   server.pem / server-key.pem  the backend's certificate (SAN nginx-mtls.flow-19.svc.cluster.local)
#   client.pem / client-key.pem  the gateway's client certificate (CN=agentgateway-client)
# Self-signed, for testing only.
set -euo pipefail
D="${1:-certs}"; mkdir -p "$D"; cd "$D"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout ca-key.pem -out ca.pem -subj "/CN=flow-19 test CA" 2>/dev/null
leaf() {  # leaf <name> <CN> <extKeyUsage> [SAN]
  openssl req -newkey rsa:2048 -nodes -keyout "$1-key.pem" -out "$1.csr" -subj "/CN=$2/O=flow-19" 2>/dev/null
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%s\n%s' "$3" "${4:+subjectAltName=$4}" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 30 -out "$1.pem" -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
leaf server nginx-mtls serverAuth "DNS:nginx-mtls.flow-19.svc.cluster.local,DNS:nginx-mtls"
leaf client agentgateway-client clientAuth
ls
