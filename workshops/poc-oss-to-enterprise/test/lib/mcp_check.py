#!/usr/bin/env python3
"""Runs inside the cluster (client pod). Usage: mcp_check.py <mcp-url> <tokens.json>
Prints one JSON line with what each identity gets from the gateway. The test compares these lines
before and after the migration, so every field is deterministic."""
import json, sys, urllib.request, urllib.error

URL, TOK = sys.argv[1], json.load(open(sys.argv[2]))

def rpc(method, params, tok, sid=None, notify=False):
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if not notify: body["id"] = 1
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if tok: h["Authorization"] = "Bearer " + tok
    if sid: h["Mcp-Session-Id"] = sid
    try:
        r = urllib.request.urlopen(urllib.request.Request(URL, json.dumps(body).encode(), h), timeout=10)
    except urllib.error.HTTPError as e:
        return e.code, None, sid
    except Exception as e:
        return "conn:" + type(e).__name__, None, sid
    raw = r.read().decode(); sid = r.headers.get("Mcp-Session-Id", sid)
    if notify or not raw.strip(): return r.status, None, sid
    for line in raw.splitlines():
        if line.startswith("data:"): raw = line[5:]
    try: return r.status, json.loads(raw), sid
    except ValueError: return r.status, {"raw": raw[:200]}, sid

def session(tok):
    st, _, sid = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "poc-test", "version": "1"}}, tok)
    if st == 200: rpc("notifications/initialized", {}, tok, sid, notify=True)
    return st, sid

def tools(tok):
    st, sid = session(tok)
    if st != 200: return "http:%s" % st
    st, res, _ = rpc("tools/list", {}, tok, sid)
    if st != 200 or not res or "result" not in res: return "list-failed:%s" % st
    # Bare tool names; a prefix (target name) would show up here and count as a difference.
    return sorted(t["name"] for t in res["result"]["tools"])

def call(tok, name, args):
    st, sid = session(tok)
    if st != 200: return "http:%s" % st
    st, res, _ = rpc("tools/call", {"name": name, "arguments": args}, tok, sid)
    if st != 200: return "denied(http %s)" % st
    if not res or "error" in res or res.get("result", {}).get("isError"): return "denied"
    text = " ".join(c.get("text", "") for c in res["result"].get("content", []))
    return "ok" if "units" in text or "SKU" in text or text == "none" else "unexpected:" + text[:80]

st_none, _ = session(None)
st_bad, _ = session(TOK["badsig"])
eng_tools = tools(TOK["eng"])
# Call by whatever name the gateway lists (handles a target prefix); fall back to the bare name.
def name_for(lst, base):
    if isinstance(lst, list):
        for t in lst:
            if t.endswith(base): return t
    return base
sales_tools = tools(TOK["sales"])
print(json.dumps({
    "no_token": st_none,
    "bad_signature": st_bad,
    "sales_tools": sales_tools,
    "eng_tools": eng_tools,
    "sales_call_low_stock": call(TOK["sales"], name_for(sales_tools, "low_stock"), {"site_id": "site-112"}),
    "eng_call_check_stock": call(TOK["eng"], name_for(sales_tools, "check_stock"), {"site_id": "site-112", "sku": "SKU-4471"}),
    "eng_call_low_stock": call(TOK["eng"], name_for(sales_tools, "low_stock"), {"site_id": "site-112"}),
}, sort_keys=True))
