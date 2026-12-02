# P3 · Under load: latency the gateway adds, and behaviour when a backend fails

<!-- nav:start -->
[All modules](README.md) · [Platform](README.md#platform) · Previous: [P2](P2-observability.md) · Next: [G1](G1-mcp-per-team-tools.md)
<!-- nav:end -->

**Area:** Platform · **Time:** 5 min

## Framing

- Teams fear a new gateway in the request path will add latency they then have to explain.
- They also need to know what callers see when a provider behind it fails.
- Next: the same request with and without the gateway under load, then a backend taken away mid-run.

**Proves:** The gateway adds about a millisecond at the median, and a failed backend returns a fast, clean 503 instead of hangs or resets.

**Needs:** [S0](S0-preflight.md). Applies `gateway/50-load-test.yaml` (route `/p3/` and its own backend copy, `p3-ops-api`). Load runs in a short-lived pod from the demo tools image, already on the node: no load tool to install. Each run is 10 clients at 200 req/s for 15 to 25 s, on the p3 route only, never the LLM route.

## Steps

**1. Add the load-test route**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
render gateway/50-load-test.yaml | kubectl --context kind-agentic-demo apply -f - && kubectl --context kind-agentic-demo -n demo-tools rollout status deploy/p3-ops-api --timeout=90s
```
- **See:** `p3-ops-api` rolled out and route `p3-load` created. It is a private copy of the ops API, so breaking it touches no other module.

**2. Direct versus through the gateway**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./modules/files/p3-load.sh baseline
```
- **See:** `direct` and `gateway` lines with p50, p95 and p99; on a laptop the delta is about 1 ms at p50 and p95. The gateway line pays for JWT validation, routing and logging on every request.

**3. The gateway's own numbers**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./modules/files/p3-load.sh metrics
```
- **See:** request count and mean latency per status for route `p3-load`, read from the proxy's Prometheus endpoint (port 15020). Any Prometheus or Grafana can scrape this.

**4. Same traffic in the Solo UI**

- **Go to:** Solo UI (http://localhost:8082).
- **Click:** **Routes**
- **See:** `p3-load` with its request rate and p95 latency. The UI reads the same telemetry, so no extra agent is needed.

**5. Take the backend away mid-run**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./modules/files/p3-load.sh failure
```
- **See:** one 25 s run with a 200 and 503 split; the 503 rows are faster than the 200s, no connection errors, and 200s return once the pod is back. The gateway answers `no backends available` at once instead of holding callers until a timeout.

**6. Why it failed, by the gateway's count**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./modules/files/p3-load.sh metrics
```
- **See:** a `503 NoHealthyBackend` row with a sub-millisecond mean beside the `200 Upstream` row. The failure reason is a metric label, so an SLO dashboard can alert on it.

## Say

- In a proof of value, agree the concurrency and SLO up front, then run the same test with and without the gateway on the customer's own cluster.
- The same failure path is where retries, failover and rate limits plug in (see [L1](L1-llm-routing-failover.md) for model failover).

## Don't claim

- Laptop numbers are not production numbers: kind on a laptop shares CPU with the load generator and everything else on it.
- This is a short smoke test, not a capacity test: 200 req/s for seconds, not sustained throughput.
- The Solo UI route view is described from P2, not shown with these exact numbers.

## Cleanup

```bash
kubectl --context kind-agentic-demo -n demo-tools delete pod -l app=p3-load --ignore-not-found
render gateway/50-load-test.yaml | kubectl --context kind-agentic-demo delete --ignore-not-found -f -
```

<!-- nav:start -->
[All modules](README.md) · [Platform](README.md#platform) · Previous: [P2](P2-observability.md) · Next: [G1](G1-mcp-per-team-tools.md)
<!-- nav:end -->
