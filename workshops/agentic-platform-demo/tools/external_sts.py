"""G4 variant: an external token service (fictional, standard library only) that does RFC 8693 token exchange
and returns OPAQUE tokens, plus the RFC 7662 introspection endpoint the backend uses to resolve them.

  POST /token       the gateway exchanges the user's IdP token here (client auth: Basic, client "agentgateway").
                    The user's token is checked live with the IdP (Keycloak introspection, client g4-external-sts);
                    the answer is a random 64-character token with no claims in it.
  POST /introspect  a backend asks who an opaque token belongs to (client auth: Basic, client "records").
  GET  /healthz

Tokens live in memory for 5 minutes. Logs one line per exchange and per introspection (no token values).
Demo credentials, not for production."""
import base64, json, os, secrets, threading, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NS = os.environ.get("TOOLS_NS", "demo-tools")
ISSUER = os.environ.get("STS_ISSUER", f"http://g4-external-sts.{NS}.svc.cluster.local:8000")
KC = os.environ.get("KC_INTROSPECT_URL",
                    "http://keycloak.keycloak.svc.cluster.local:8080/realms/agentregistry-enterprise/protocol/openid-connect/token/introspect")
KC_CLIENT = ("g4-external-sts", "g4-external-sts-demo-secret-not-for-prod")
CLIENTS = {"token": ("agentgateway", "g4-exchanger-demo-secret-not-for-prod"),
           "introspect": ("records", "records-introspect-demo-secret-not-for-prod")}
TTL = 300
TOKENS, LOCK = {}, threading.Lock()
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"

def basic(user, pw):
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

def idp_introspect(token):
    req = urllib.request.Request(KC, urllib.parse.urlencode({"token": token}).encode(),
                                 {"Authorization": basic(*KC_CLIENT), "Content-Type": "application/x-www-form-urlencoded"})
    return json.load(urllib.request.urlopen(req, timeout=10))

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200, {"ok": True}) if self.path == "/healthz" else self.reply(404, {"error": "not_found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if path not in ("/token", "/introspect"):
            return self.reply(404, {"error": "not_found"})
        form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()).items()}
        if self.headers.get("Authorization", "") != basic(*CLIENTS[path[1:]]):
            print(f"{path}: refused, unknown client", flush=True)
            return self.reply(401, {"error": "invalid_client"})
        return self.token(form) if path == "/token" else self.introspect(form)

    def token(self, form):
        if form.get("grant_type") != EXCHANGE or not form.get("subject_token"):
            return self.reply(400, {"error": "unsupported_grant_type" if form.get("grant_type") != EXCHANGE else "invalid_request"})
        try:
            user = idp_introspect(form["subject_token"])
        except Exception as e:
            print(f"exchange: IdP introspection failed: {e.__class__.__name__}", flush=True)
            return self.reply(503, {"error": "temporarily_unavailable"})
        if not user.get("active"):
            print("exchange: refused, the user's token is not active at the IdP", flush=True)
            return self.reply(400, {"error": "invalid_grant", "error_description": "subject token is not active"})
        opaque = secrets.token_hex(32)
        claims = {"active": True, "iss": ISSUER, "sub": user.get("sub"), "username": user.get("preferred_username") or user.get("username"),
                  "groups": user.get("groups", []), "aud": form.get("audience", ""), "client_id": "agentgateway",
                  "subject_issuer": user.get("iss"), "exp": int(time.time()) + TTL}
        with LOCK:
            now = time.time()
            for k in [k for k, v in TOKENS.items() if v["exp"] < now]:
                del TOKENS[k]
            TOKENS[opaque] = claims
            n = len(TOKENS)
        print(f"exchange: user {claims['username']} (sub {claims['sub']}), aud {claims['aud'] or '-'}: issued opaque token {opaque[:8]}... ({n} active)", flush=True)
        self.reply(200, {"access_token": opaque, "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                         "token_type": "Bearer", "expires_in": TTL})

    def introspect(self, form):
        tok = form.get("token", "")
        with LOCK:
            c = TOKENS.get(tok)
        if not c or c["exp"] < time.time():
            print(f"introspect: {tok[:8]}... inactive", flush=True)
            return self.reply(200, {"active": False})
        print(f"introspect: {tok[:8]}... active, user {c['username']}", flush=True)
        self.reply(200, c)

if __name__ == "__main__":
    print(f"external token service on :8000, issuer {ISSUER}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
