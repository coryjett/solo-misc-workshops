"""G6 guardrail service: a third-party policy check on every MCP tool call (agentgateway ExtMCP, gRPC).
The gateway sends each tools/call here twice: before it reaches the tool (CheckRequest: allow or refuse,
reading the caller and the tool arguments) and after it returns (CheckResponse: redact the result).
Rules live in the ConfigMap g6-guard-rules (key rules.json). The service re-reads it from the Kubernetes API
every 2 seconds, so a rule change needs no restart and no gateway change."""
import json, os, re, ssl, time, threading, urllib.request
from concurrent import futures
import grpc
import ext_mcp_pb2 as pb, ext_mcp_pb2_grpc as rpc

NS = os.environ.get("RULES_NAMESPACE", "agentgateway-system")
CM = os.environ.get("RULES_CONFIGMAP", "g6-guard-rules")
SA = "/var/run/secrets/kubernetes.io/serviceaccount"
RULES = {"regions": {}, "users": {}, "blocked_tools": [], "redact": [], "approval_url": ""}
VERSION = {"rv": None}

def log(**kw):
    print(json.dumps(kw, sort_keys=True), flush=True)

def fetch_rules():
    url = f"https://kubernetes.default.svc/api/v1/namespaces/{NS}/configmaps/{CM}"
    tok = open(f"{SA}/token").read()
    ctx = ssl.create_default_context(cafile=f"{SA}/ca.crt")
    cm = json.load(urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": "Bearer " + tok}), context=ctx, timeout=5))
    return cm["metadata"]["resourceVersion"], json.loads(cm["data"]["rules.json"])

def reload_loop():
    while True:
        try:
            rv, new = fetch_rules()
            if rv != VERSION["rv"]:
                for p in new.get("redact", []):
                    re.compile(p["regex"])
                RULES.clear(); RULES.update(new); VERSION["rv"] = rv
                log(msg="rules reloaded", version=rv, users=RULES.get("users"))
        except Exception as e:  # keep enforcing the last good rules
            log(msg="rules reload failed", error=f"{type(e).__name__}: {e}")
        time.sleep(2)

def deny(reason, user, tool):
    log(msg="deny", user=user, tool=tool, reason=reason)
    return pb.McpRequestResult(error=pb.AuthorizationError(code=pb.AuthorizationError.PERMISSION_DENIED, reason=reason))

def redact_str(s, hits):
    for p in RULES.get("redact", []):
        s, n = re.subn(p["regex"], f"[{p['name']} REDACTED BY GUARD]", s)
        if n: hits[p["name"]] = hits.get(p["name"], 0) + n
    return s

def redact_obj(o, hits):
    if isinstance(o, str): return redact_str(o, hits)
    if isinstance(o, list): return [redact_obj(x, hits) for x in o]
    if isinstance(o, dict): return {k: redact_obj(v, hits) for k, v in o.items()}
    return o

class Guard(rpc.ExtMcpServicer):
    def CheckRequest(self, req, ctx):
        md = dict(req.metadata_context.fields)
        user = md["user"].string_value if "user" in md else ""
        if req.method != "tools/call":
            return pb.McpRequestResult(**{"pass": pb.Pass()})
        params = json.loads(req.mcp_request or b"{}")
        tool, args = params.get("name", ""), params.get("arguments") or {}
        if any(tool == b or tool.endswith("_" + b) for b in RULES.get("blocked_tools", [])):
            return deny(f"guard: tool {tool} is switched off for everyone", user, tool)
        allowed = RULES.get("users", {}).get(user)
        if allowed is None:
            return deny(f"guard: no rules for caller '{user}'", user, tool)
        # site_id may sit at the top level or nested (OpenAPI tools put arguments under path/query/body),
        # and may be a list. Collect every value; a site_id that is not a string, number or list of them is refused.
        sites, bad = [], []
        def walk(v):
            if isinstance(v, dict):
                for k, x in v.items():
                    if k == "site_id":
                        for y in (x if isinstance(x, list) else [x]):
                            (sites if isinstance(y, (str, int)) else bad).append(y)
                    else:
                        walk(x)
            elif isinstance(v, list):
                for x in v: walk(x)
        walk(args)
        if bad:
            return deny(f"guard: unreadable site_id in the arguments of {tool}", user, tool)
        # Fail closed: tools that act on a site must name one the guard can check.
        if not sites and any(tool == t or tool.endswith("_" + t) for t in RULES.get("site_tools", ["check_stock", "low_stock", "get_site_hours", "get_on_call_staff"])):
            return deny(f"guard: {tool} needs a site_id the guard can check", user, tool)
        site = None
        for site in map(str, sites):
            region = next((r for r, ss in RULES.get("regions", {}).items() if site in ss), None)
            if region is None or region not in allowed:
                return deny(f"guard: {site} is in region {region or 'unknown'}; {user} may only query {', '.join(allowed)}. "
                            f"Request access: {RULES.get('approval_url', '')}?user={user}&site={site}", user, tool)
        log(msg="allow", user=user, tool=tool, site=site)
        return pb.McpRequestResult(**{"pass": pb.Pass()})

    def CheckResponse(self, resp, ctx):
        if resp.method != "tools/call" or not resp.mcp_response:
            return pb.McpResponseResult(**{"pass": pb.Pass()})
        hits = {}
        out = redact_obj(json.loads(resp.mcp_response), hits)
        if not hits:
            return pb.McpResponseResult(**{"pass": pb.Pass()})
        log(msg="redact", hits=hits)
        return pb.McpResponseResult(mutated=json.dumps(out).encode())

if __name__ == "__main__":
    threading.Thread(target=reload_loop, daemon=True).start()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    rpc.add_ExtMcpServicer_to_server(Guard(), server)
    server.add_insecure_port("0.0.0.0:" + os.environ.get("PORT", "9001"))
    server.start(); log(msg="g6 guard listening", port=os.environ.get("PORT", "9001"))
    server.wait_for_termination()
