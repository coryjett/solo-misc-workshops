#!/usr/bin/env python3
"""G8 client: an MCP call that carries two credentials, or only one, or none.
  ./tools/g8-dual/g8.py <creds> list
  ./tools/g8-dual/g8.py <creds> call <tool> '<json args>'
      creds: none | user | workload | both | swapped (the workload JWT sent as the Bearer token)
             | nameless (both, but the user token comes from client g8-nameless: active, no user name or groups)
  ./tools/g8-dual/g8.py login <user>    sign in and keep the session (.secrets/g8-session.json); user and both use it
  ./tools/g8-dual/g8.py logout          sign that session out at Keycloak; its access token is now revoked
User token: a Keycloak access token in Authorization (password grant, password = username), the saved
session if there is one, else a fresh token for $G8_USER (default eng-dev).
G8_FORGE_USER=<name> also sends x-user-id: <name>, as a client trying to choose its own identity.
Workload token: a short-lived JWT in the x-workload-token header, signed with the stand-in workload identity
provider's key (tools/g8-dual/keys.sh). Target: $G8_URL (default http://localhost:8081/dual/mcp)."""
import base64, json, os, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SECRETS = os.path.join(DIR, ".secrets")
SESSION = os.path.join(SECRETS, "g8-session.json")
ISSUER = os.environ.get("OIDC_ISSUER", "http://keycloak.localhost:8090/realms/agentregistry-enterprise")
URL = os.environ.get("G8_URL", os.environ.get("GW_URL", "http://localhost:8081") + "/dual/mcp")
WORKLOAD_HEADER = "x-workload-token"
WORKLOAD_ISSUER = "https://workload-idp.lab.internal"
WORKLOAD_ID = "report-builder"
WORKLOAD_AUD = "g8-dual-mcp"

def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def keycloak(path, form):
    req = urllib.request.Request(ISSUER + "/protocol/openid-connect/" + path, urllib.parse.urlencode(form).encode())
    try:
        raw = urllib.request.urlopen(req, timeout=20).read().decode()
    except urllib.error.HTTPError as e:
        sys.exit(f"Keycloak {path}: HTTP {e.code}: {e.read().decode()[:200]}")
    return json.loads(raw) if raw.strip() else {}

def login(user, client="are-cli"):
    return keycloak("token", {"grant_type": "password", "client_id": client, "username": user, "password": user, "scope": "openid"})

def user_token():
    if os.path.exists(SESSION):
        s = json.load(open(SESSION))
        return s["access_token"], s["user"] + " (saved session)"
    u = os.environ.get("G8_USER", "eng-dev")
    return login(u)["access_token"], u

def workload_token():
    key = os.path.join(SECRETS, "g8-workload.key")
    jwks = os.path.join(SECRETS, "g8-workload-jwks.json")
    if not os.path.exists(key):
        sys.exit("no workload key: run ./tools/g8-dual/keys.sh (04-gateway-config.sh runs it)")
    kid = json.load(open(jwks))["keys"][0]["kid"]
    now = int(time.time())
    head = {"alg": "RS256", "typ": "JWT", "kid": kid}
    claims = {"iss": WORKLOAD_ISSUER, "sub": WORKLOAD_ID, "aud": WORKLOAD_AUD, "iat": now, "nbf": now - 5, "exp": now + 600}
    signing_input = b64(json.dumps(head, separators=(",", ":")).encode()) + "." + b64(json.dumps(claims, separators=(",", ":")).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=signing_input.encode(), capture_output=True, check=True).stdout
    return signing_input + "." + b64(sig)

def rpc(method, params, headers, sid=None, notify=False):
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if not notify: body["id"] = 1
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **headers}
    if sid: h["Mcp-Session-Id"] = sid
    try:
        r = urllib.request.urlopen(urllib.request.Request(URL, json.dumps(body).encode(), h), timeout=30)
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code}: {e.read().decode()[:300] or e.reason}")
        sys.exit(0)
    raw = r.read().decode()
    sid = r.headers.get("Mcp-Session-Id", sid)
    if notify or not raw.strip(): return None, sid
    for line in raw.splitlines():
        if line.startswith("data:"): raw = line[5:]
    return json.loads(raw), sid

def main(argv):
    if len(argv) < 2: sys.exit(__doc__)
    if argv[1] == "login":
        u = argv[2] if len(argv) > 2 else "eng-dev"
        t = login(u)
        os.makedirs(SECRETS, exist_ok=True)
        with open(SESSION, "w") as f: json.dump({"user": u, "access_token": t["access_token"], "refresh_token": t["refresh_token"]}, f)
        os.chmod(SESSION, 0o600)
        return print(f"signed in as {u}; user and both now send this session's token (expires in {t['expires_in']}s)")
    if argv[1] == "logout":
        if not os.path.exists(SESSION): return print("no saved session")
        s = json.load(open(SESSION))
        keycloak("logout", {"client_id": "are-cli", "refresh_token": s["refresh_token"]})
        return print(f"signed {s['user']} out at Keycloak; the saved token is unchanged, still unexpired, and now revoked")
    if argv[1] == "forget":
        if os.path.exists(SESSION): os.remove(SESSION)
        return print("saved session removed; user and both mint fresh tokens again")
    creds, op = argv[1], argv[2]
    headers, said = {}, []
    if creds in ("user", "both"):
        tok, who = user_token()
        headers["Authorization"] = "Bearer " + tok; said.append(f"user token ({who})")
    if creds == "nameless":
        u = os.environ.get("G8_USER", "eng-dev")
        headers["Authorization"] = "Bearer " + login(u, "g8-nameless")["access_token"]; said.append(f"user token ({u}, via g8-nameless: no user name claim)")
    if creds in ("workload", "both", "nameless"):
        headers[WORKLOAD_HEADER] = workload_token(); said.append(f"workload token ({WORKLOAD_ID}, in {WORKLOAD_HEADER})")
    if creds == "swapped":
        headers["Authorization"] = "Bearer " + workload_token(); said.append("workload token in Authorization, nothing in " + WORKLOAD_HEADER)
    if creds not in ("none", "user", "workload", "both", "swapped", "nameless"): sys.exit(__doc__)
    if os.environ.get("G8_FORGE_USER"):   # a client trying to name its own user; the gateway must overwrite it
        headers["x-user-id"] = os.environ["G8_FORGE_USER"]; said.append("its own x-user-id: " + os.environ["G8_FORGE_USER"])
    print("sending: " + (", ".join(said) or "no credentials"))
    _, sid = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "g8-demo", "version": "1"}}, headers)
    rpc("notifications/initialized", {}, headers, sid, notify=True)
    if op == "list":
        res, _ = rpc("tools/list", {}, headers, sid)
        if "error" in res: return print("DENIED/ERROR:", json.dumps(res["error"]))
        tools = sorted(t["name"] for t in res["result"]["tools"])
        print(f"{len(tools)} tools"); [print("  " + t) for t in tools]
    else:
        res, _ = rpc("tools/call", {"name": argv[3], "arguments": json.loads(argv[4]) if len(argv) > 4 else {}}, headers, sid)
        if "error" in res: return print("DENIED/ERROR:", json.dumps(res["error"]))
        for c in res["result"].get("content", []): print(c.get("text", c))
        if res["result"].get("isError"): print("(isError)")

if __name__ == "__main__":
    main(sys.argv)
