#!/usr/bin/env python3
"""Test identity provider without a server: an RSA key, its JWKS, and signed RS256 tokens.
Usage: jwt.py <outdir>   writes jwks.json and tokens.json (sales, eng, badsig). Needs openssl.
Tokens are throwaway test credentials signed by a key that lives only on the CI runner."""
import base64, json, os, subprocess, sys, time

out = sys.argv[1]
ISS, AUD = "https://poc-idp.test", "mcp-gateway"

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def openssl(*a, inp=None): return subprocess.run(["openssl", *a], input=inp, capture_output=True, check=True).stdout

def newkey(path):
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path)
    mod = openssl("rsa", "-in", path, "-noout", "-modulus").decode().strip().split("=", 1)[1]
    return bytes.fromhex(mod)

def sign(key, kid, claims):
    h = b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode())
    p = b64u(json.dumps(claims).encode())
    sig = openssl("dgst", "-sha256", "-sign", key, inp=f"{h}.{p}".encode())
    return f"{h}.{p}.{b64u(sig)}"

good, bad = os.path.join(out, "idp.pem"), os.path.join(out, "rogue.pem")
n = newkey(good); newkey(bad)
jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "poc-1", "n": b64u(n), "e": "AQAB"}]}
now = int(time.time())
def claims(sub, groups): return {"iss": ISS, "aud": AUD, "sub": sub, "groups": groups, "iat": now, "exp": now + 4 * 3600}
tokens = {
    "sales": sign(good, "poc-1", claims("alice", ["sales"])),
    "eng": sign(good, "poc-1", claims("bob", ["eng"])),
    "badsig": sign(bad, "poc-1", claims("mallory", ["sales"])),
}
json.dump(jwks, open(os.path.join(out, "jwks.json"), "w"))
json.dump(tokens, open(os.path.join(out, "tokens.json"), "w"))
print(json.dumps(jwks, separators=(",", ":")))
