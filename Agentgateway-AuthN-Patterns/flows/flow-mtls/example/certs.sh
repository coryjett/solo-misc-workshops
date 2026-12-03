#!/usr/bin/env bash
# Test certificates for the mTLS listener, written to ./certs (or $1):
#   ca.pem / ca-key.pem          the CA that the listener trusts for client certificates
#   server.pem / server-key.pem  the gateway's serving certificate (SAN localhost)
#   client.pem / client-key.pem  a client certificate from the trusted CA (CN=agent-a)
#   rogue-*.pem                  a CA and a client certificate the listener does not trust
# Self-signed, for testing only.
set -euo pipefail
D="${1:-certs}"; mkdir -p "$D"; cd "$D"
ca() { openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout "$1-key.pem" -out "$1.pem" -subj "/CN=$2" 2>/dev/null; }
leaf() {  # leaf <name> <ca> <CN> <extKeyUsage> [SAN]
  openssl req -newkey rsa:2048 -nodes -keyout "$1-key.pem" -out "$1.csr" -subj "/CN=$3" 2>/dev/null
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%s\n%s' "$4" "${5:+subjectAltName=$5}" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2-key.pem" -CAcreateserial -days 30 -out "$1.pem" -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
ca ca "flow-mtls test CA"
leaf server ca localhost serverAuth "DNS:localhost,DNS:flow-mtls.agentgateway-system.svc.cluster.local"
leaf client ca agent-a clientAuth
ca rogue-ca "untrusted CA"
leaf rogue-client rogue-ca agent-x clientAuth
ls
