#!/usr/bin/env python3
"""Verify an ES256 JWT against an EC public key (PEM) with openssl, using only the standard library.

Usage: verify_es256.py <jwt> <public-key.pem>
Prints "signature OK" and exits 0, or prints the reason and exits 1.
"""
import base64
import os
import subprocess
import sys
import tempfile


def b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def der_int(b):
    b = b.lstrip(b"\0") or b"\0"
    if b[0] & 0x80:
        b = b"\0" + b
    return b"\x02" + bytes([len(b)]) + b


token, pub = sys.argv[1], sys.argv[2]
h, p, s = token.split(".")
sig = b64(s)
if len(sig) != 64:
    print("not an ES256 signature (length %d)" % len(sig))
    sys.exit(1)
body = der_int(sig[:32]) + der_int(sig[32:])
der = b"\x30" + bytes([len(body)]) + body
with tempfile.TemporaryDirectory() as d:
    open(os.path.join(d, "data"), "wb").write((h + "." + p).encode())
    open(os.path.join(d, "sig"), "wb").write(der)
    r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub, "-signature",
                        os.path.join(d, "sig"), os.path.join(d, "data")], capture_output=True, text=True)
out = (r.stdout + r.stderr).strip()
print("signature OK" if r.returncode == 0 else "signature check failed: " + out)
sys.exit(r.returncode)
