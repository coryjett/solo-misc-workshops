#!/usr/bin/env bash
# P3 load runs, laptop-safe: 10 concurrent clients paced to 200 req/s in total, 15 s per run, only the p3 route and its own backend copy.
# Never loads /v1 (the LLM route). The load runs in a short-lived pod in the cluster (the demo tools image,
# already on the node, no pull) so "direct" and "through the gateway" are measured from the same place.
#   p3-load.sh baseline   same GET straight to p3-ops-api, then through the gateway with a JWT; p50/p95/p99
#   p3-load.sh metrics    the gateway's own Prometheus counters and latency histogram for the p3 route
#   p3-load.sh failure    a 25 s run through the gateway; p3-ops-api is scaled to 0 mid-run, then back to 1
set -euo pipefail
DIR="$(cd "$(dirname "$0")/../.." && pwd)"; ENV_QUIET=1 . "$DIR/env.sh" >/dev/null 2>&1
K="kubectl --context $KCTX"
C="${P3_CONC:-10}" D="${P3_SECS:-15}" RATE="${P3_RATE:-200}"   # RATE = total requests/s, paced
DIRECT="http://p3-ops-api.${TOOLS_NS}.svc.cluster.local:8000/sites/1/hours"
VIA_GW="http://mcp-gateway.agentgateway-system.svc.cluster.local:8080/p3/sites/1/hours"

# One load run inside the cluster. Prints count, rate, status mix and p50/p95/p99 in ms.
load() { # <label> <url> [bearer]
  $K -n "$TOOLS_NS" run "p3-load-$RANDOM" --rm -i --quiet --restart=Never --image="$TOOLS_IMAGE" \
    --image-pull-policy=Never --labels=app=p3-load -- python3 -c '
import http.client, sys, threading, time, collections, urllib.parse
label, url, tok, conc, secs, rate = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5]), float(sys.argv[6])
gap = conc / rate
u = urllib.parse.urlsplit(url); hdr = {"Authorization": "Bearer " + tok} if tok else {}
lat, codes, lock = [], collections.Counter(), threading.Lock(); end = time.time() + secs
def worker():
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    nxt = time.time()
    while time.time() < end:
        nxt += gap; time.sleep(max(0, nxt - time.time()))
        t = time.perf_counter()
        try:
            c.request("GET", u.path, headers=hdr); r = c.getresponse(); r.read(); code = str(r.status)
        except Exception:
            code = "conn-error"; c.close(); c = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
        ms = (time.perf_counter() - t) * 1000
        with lock: lat.append((ms, code)); codes[code] += 1
ts = [threading.Thread(target=worker) for _ in range(conc)]
[t.start() for t in ts]; [t.join() for t in ts]
def pct(xs):
    xs = sorted(xs); p = lambda q: xs[min(len(xs) - 1, int(q * len(xs)))]
    return "p50=%6.2fms  p95=%6.2fms  p99=%6.2fms" % (p(.5), p(.95), p(.99))
print("%-12s n=%-6d %5.0f req/s  %s  status=%s" % (label, len(lat), len(lat) / secs, pct([m for m, _ in lat]), dict(codes)))
if len(codes) > 1:
    for code in sorted(codes): print("  %-10s n=%-6d %s" % (code, codes[code], pct([m for m, c in lat if c == code])))
' "$1" "$2" "${3:-}" "$C" "${SECS:-$D}" "$RATE"
}

case "${1:-}" in
  baseline)
    tok="$(token eng-dev)"
    echo "$C clients, $RATE req/s, ${D}s each, GET /sites/1/hours"
    load direct  "$DIRECT"
    load gateway "$VIA_GW" "$tok"
    ;;
  metrics)
    pod="$($K -n agentgateway-system get pod -l gateway.networking.k8s.io/gateway-name=mcp-gateway -o name | head -1)"
    $K -n agentgateway-system port-forward "$pod" 15020:15020 >/dev/null 2>&1 & pf=$!
    trap 'kill $pf 2>/dev/null' EXIT; sleep 2
    echo "gateway Prometheus metrics, route agentgateway-system/p3-load (counters since the proxy started):"
    curl -s localhost:15020/metrics | grep 'route="agentgateway-system/p3-load"' |
      grep -E '^agentgateway_request_duration_seconds_(count|sum)' | awk '
        { match($0, /status="[0-9]+"/); st = substr($0, RSTART + 8, 3); match($0, /reason="[A-Za-z]+"/); rs = substr($0, RSTART + 8, RLENGTH - 9)
          k = st " " rs; if ($0 ~ /_count/) n[k] = $NF; else sum[k] = $NF }
        END { for (k in n) printf "  status %-24s requests=%-8d mean=%.2fms\n", k, n[k], 1000 * sum[k] / n[k] }' | sort
    ;;
  failure)
    # One 25 s run through the gateway. At 5 s p3-ops-api goes to 0 replicas, at 13 s back to 1.
    tok="$(token eng-dev)"
    echo "$C clients, $RATE req/s, 25s through the gateway; p3-ops-api down from 5s to about 15s (shared ops-api untouched)"
    ( sleep 5; $K -n "$TOOLS_NS" scale deploy/p3-ops-api --replicas=0 >/dev/null; echo "  [5s] p3-ops-api scaled to 0" >&2
      sleep 8; $K -n "$TOOLS_NS" scale deploy/p3-ops-api --replicas=1 >/dev/null; echo "  [13s] p3-ops-api scaled to 1" >&2 ) &
    SECS=25 load failure "$VIA_GW" "$tok" || true
    wait
    $K -n "$TOOLS_NS" scale deploy/p3-ops-api --replicas=1 >/dev/null
    $K -n "$TOOLS_NS" rollout status deploy/p3-ops-api --timeout=90s >/dev/null && echo "p3-ops-api ready again"
    ;;
  *) echo "usage: $0 baseline|metrics|failure" >&2; exit 2 ;;
esac
