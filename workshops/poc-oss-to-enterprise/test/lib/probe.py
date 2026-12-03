#!/usr/bin/env python3
"""Runs inside the cluster (probe pod): an MCP initialize with a valid token every 100 ms against the
gateway Service, one line per attempt: <epoch-ms> <status>. The test reads the log to measure the gap."""
import json, sys, time, urllib.request, urllib.error
URL, tok = sys.argv[1], json.load(open(sys.argv[2]))["sales"]
body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "probe", "version": "1"}}}).encode()
h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Authorization": "Bearer " + tok}
while True:
    t = int(time.time() * 1000)
    try:
        r = urllib.request.urlopen(urllib.request.Request(URL, body, h), timeout=2); r.read(); st = r.status
    except urllib.error.HTTPError as e: st = e.code
    except Exception as e: st = "ERR-" + type(e).__name__
    print(t, st, flush=True)
    time.sleep(0.1)
