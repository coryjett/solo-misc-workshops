#!/usr/bin/env python3
"""Mask secret values in text on stdin. Everything that reaches a CI log, summary or artifact goes through it.

Secrets are read from the environment, never from argv: SOLO_LICENSE_KEY, AGENTGATEWAY_LICENSE_KEY and any
variable named in REDACT_VARS (space separated). Each value of 8 characters or more is masked in its raw
form, JSON-escaped, and base64 (standard and URL-safe) at all three byte alignments; any base64 blob that
decodes to text holding a secret is masked too. Shorter values are ignored, because they would mask
unrelated text.
"""
import base64
import binascii
import json
import os
import re
import sys

names = {"SOLO_LICENSE_KEY", "AGENTGATEWAY_LICENSE_KEY"} | set(os.environ.get("REDACT_VARS", "").split())
secrets = set()
for k in names:
    v = os.environ.get(k, "").strip()
    if len(v) >= 8:
        secrets.add(v)

forms = set()
for v in secrets:
    forms.add(v)
    forms.add(json.dumps(v)[1:-1])
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        for n in range(3):
            e = enc(b"\0" * n + v.encode()).decode().rstrip("=")
            # Drop the characters that mix bits of the padding or the neighbouring bytes.
            forms.add(e[(4 * n + 2) // 3 + 1:-2] if n else e[:-2])


def scrub(m):
    t = m.group(0)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = dec(t + "=" * (-len(t) % 4)).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if any(v in raw for v in secrets):
            return "***"
    return t


data = sys.stdin.read()
if secrets:
    data = re.sub(r"[A-Za-z0-9+/_-]{16,}={0,2}", scrub, data)
    for f in sorted((f for f in forms if len(f) >= 8), key=len, reverse=True):
        data = data.replace(f, "***")
sys.stdout.write(data)
