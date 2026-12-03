#!/usr/bin/env bash
# G8: the stand-in workload identity provider's signing key. Made once per machine in .secrets/ (gitignored),
# like the realm key and the lab CA. Writes the private key (signs workload JWTs, tools/g8-dual/g8.py) and the
# public JWKS (the gateway checks signatures against it, gateway/54-dual-credential.yaml). Idempotent.
# No external provider: in production the workload platform publishes the JWKS and the gateway fetches it.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/../.." && pwd)"
S="$DIR/.secrets"
mkdir -p "$S" && chmod 700 "$S"
if [ ! -f "$S/g8-workload.key" ]; then
  openssl genrsa -out "$S/g8-workload.key" 2048 2>/dev/null
  chmod 600 "$S/g8-workload.key"
  rm -f "$S/g8-workload-jwks.json"
fi
if [ ! -f "$S/g8-workload-jwks.json" ]; then
  MOD="$(openssl rsa -in "$S/g8-workload.key" -noout -modulus 2>/dev/null | cut -d= -f2)" \
  python3 - "$S/g8-workload-jwks.json" <<'PY'
import base64, hashlib, json, os, sys
n = bytes.fromhex(os.environ["MOD"])
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
kid = hashlib.sha256(n).hexdigest()[:16]
jwks = {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": b64(n), "e": "AQAB"}]}
open(sys.argv[1], "w").write(json.dumps(jwks, separators=(",", ":")))
PY
fi
echo "g8 workload key ready: kid $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["keys"][0]["kid"])' "$S/g8-workload-jwks.json")"
