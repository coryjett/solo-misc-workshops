#!/usr/bin/env python3
"""L8: one Anthropic Messages API call through the gateway, shaped like Claude Code's (same path, headers, body).
  ./modules/files/l8-messages.py <user|none> "<prompt>" [--stream | --count] [--model NAME]
Gets a Keycloak token for <user> (password = username) and sends it as Authorization: Bearer and x-api-key,
as Claude Code does with an apiKeyHelper. Calls $GW_URL/code/v1/messages (model code-assist unless --model).
--stream asks for server-sent events, as Claude Code does; --count calls count_tokens.
Prints one status line and the answer. Never prints the token. Always exits 0 so a refusal is shown, not fatal."""
import json, os, sys, urllib.request, urllib.parse, urllib.error

ISSUER = os.environ.get("OIDC_ISSUER", "http://keycloak.localhost:8090/realms/agentregistry-enterprise")
BASE = os.environ.get("GW_URL", "http://localhost:8081") + "/code"

def token(user):
    data = urllib.parse.urlencode({"grant_type": "password", "client_id": "are-cli", "username": user,
                                   "password": user, "scope": "openid"}).encode()
    return json.load(urllib.request.urlopen(ISSUER + "/protocol/openid-connect/token", data))["access_token"]

user, prompt = sys.argv[1], sys.argv[2]
args = sys.argv[3:]
mode = next((a for a in args if a in ("--stream", "--count")), "")
model = args[args.index("--model") + 1] if "--model" in args else "code-assist"
h = {"content-type": "application/json", "anthropic-version": "2023-06-01", "User-Agent": "l8-demo (Claude Code shaped)"}
if user != "none":
    tok = token(user)
    h["Authorization"] = "Bearer " + tok
    h["x-api-key"] = tok
body = {"model": model, "max_tokens": 80, "messages": [{"role": "user", "content": prompt}]}
path = "/v1/messages"
if mode == "--stream":
    body["stream"] = True
elif mode == "--count":
    path = "/v1/messages/count_tokens"
    body.pop("max_tokens")
try:
    resp = urllib.request.urlopen(urllib.request.Request(BASE + path, json.dumps(body).encode(), h), timeout=120)
except urllib.error.HTTPError as e:
    print(f"{user}: HTTP {e.code} {e.read().decode(errors='replace')[:240]}")
    sys.exit(0)
except Exception as e:  # network trouble: say so, the presenter retries
    print(f"{user}: request failed: {e}")
    sys.exit(0)

if mode == "--stream":
    events, text, model = [], [], None
    for raw in resp:
        line = raw.decode(errors="replace").strip()
        if line.startswith("event:"):
            name = line[6:].strip()
            if not events or events[-1] != name:
                events.append(name)
        elif line.startswith("data:"):
            try:
                d = json.loads(line[5:])
            except ValueError:
                continue
            model = (d.get("message") or {}).get("model") or model
            text.append((d.get("delta") or {}).get("text") or "")
    print(f"{user}: HTTP {resp.status} streamed, model={model}")
    print("  events: " + ", ".join(events))
    print("  answer: " + "".join(text).strip()[:300])
elif mode == "--count":
    print(f"{user}: HTTP {resp.status} {resp.read().decode()[:200]}")
else:
    d = json.load(resp)
    text = " ".join(b.get("text", "") for b in d.get("content", []) if b.get("type") == "text").strip()
    u = d.get("usage") or {}
    print(f"{user}: HTTP {resp.status} type={d.get('type')} role={d.get('role')} model={d.get('model')} "
          f"stop_reason={d.get('stop_reason')} input_tokens={u.get('input_tokens')} output_tokens={u.get('output_tokens')}")
    print("  answer: " + text[:300])
