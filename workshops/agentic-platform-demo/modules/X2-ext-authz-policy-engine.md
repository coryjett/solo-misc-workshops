# X2 · Your policy engine decides: OPA over ext_authz

<!-- nav:start -->
[All modules](README.md) · [Platform](README.md#platform) · Previous: [X1](X1-extension-points.md) · Next: [X3](X3-cedar-policy-engine.md)
<!-- nav:end -->

**Area:** Platform · **Time:** 6 min

## Framing

- Many security teams already write access rules in a policy engine (OPA/Rego, Cedar) and want one place to own them.
- Rebuilding those rules in every gateway's own format splits the source of truth and slows every change.
- Next: the gateway asks your policy engine on every MCP call, with the caller's identity and the tool arguments, and enforces the answer.

**Proves:** A stock OPA server is the policy decision point for an MCP route over ext_authz. It allows or denies by group and by a tool argument, a policy change takes effect with no gateway change, and the route fails closed when the engine is down.

- The gateway forwards the headers and the JSON-RPC body; OPA reads the groups from the verified token and the tool name and arguments from the body.
- Adapted from the workshop's [BYO gRPC ext_authz labs](https://github.com/solo-io/fe-enterprise-agentgateway-workshop/tree/main/labs/security) (OPA) and the lab's own Cedar ext_authz workshop.

**Needs:** [S0](S0-preflight.md), Docker on the laptop (pulls `openpolicyagent/opa:1.10.1-envoy-static` once) and `jq`. Uses its own route localhost:8081/pdp/mcp (same three systems, team rules, guardrails and On-Behalf-Of as /mcp) so no other module ever depends on OPA. The Rego is in ConfigMap `x2-opa-policy`: tool calls allowed for `team-engineering` and `are-admins`, and never for customer `C-1002`.

## Steps

**1. Start OPA and open the PDP route**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
./tools/x2-opa/setup.sh
export MCP_URL=$GW_URL/pdp/mcp
./scripts/mcp.py eng-dev list
```
- **See:** `x2-opa ready: 1 replica(s), route http://localhost:8081/pdp/mcp`, then eng-dev's usual 6 tools. The handshake and tools/list pass: the policy only judges tool calls.

**2. OPA allows a call**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1001"}'
```
- **See:** `Customer C-1001: Jordan Rivera` with DOB and phone redacted. OPA said yes, then the gateway's own team rules and guardrails still ran.

**3. OPA denies on a tool argument**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1002"}'   # denied by OPA (403)
```
- **See:** `HTTP 403: denied by OPA: customer C-1002 is restricted`. Same user, same tool, a different argument: the decision reads the request body.

**4. OPA denies by group where the gateway would allow**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
MCP_URL=$GW_URL/mcp ./scripts/mcp.py sales-dev call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'
./scripts/mcp.py sales-dev call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'   # denied by OPA (403)
```
- **See:** `{"site_id":"site-205","hours":"7am-10pm"}` on /mcp, then `HTTP 403: denied by OPA: no group of sales-dev may call tools here` on /pdp/mcp. The gateway's team rule allows it; the policy engine does not, and both must say yes.

**5. The decisions in OPA's log**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context $KCTX -n agentgateway-system logs deploy/x2-opa --since=5m | grep '"Decision Log"' | jq -c 'select(.input.parsed_body.method=="tools/call") | {user: .result.headers["x-x2-user"], tool: .input.parsed_body.params.name, args: .input.parsed_body.params.arguments, allowed: .result.allowed, reason: .result.body}'
```
- **See:** one line per call: eng-dev allowed for C-1001, denied for C-1002, sales-dev denied. The audit trail lives with the policy owner; the bearer token is masked out of the log.

**6. Change the policy, not the gateway**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context $KCTX -n agentgateway-system get cm x2-opa-policy -o yaml | sed 's/{"team-engineering", "are-admins"}/{"team-engineering", "team-sales", "are-admins"}/' | kubectl --context $KCTX apply -f -
kubectl --context $KCTX -n agentgateway-system rollout restart deploy/x2-opa
kubectl --context $KCTX -n agentgateway-system rollout status deploy/x2-opa --timeout=90s
./scripts/mcp.py sales-dev call opsapi_get_site_hours '{"path":{"site_id":"site-205"}}'
```
- **See:** `{"site_id":"site-205","hours":"7am-10pm"}`. One line of Rego changed and OPA reloaded; no gateway object changed.
- In production the Rego comes from Git or an OPA bundle server, so OPA picks it up without a restart.

**7. OPA down: the route fails closed**

- **Go to:** stay in Terminal 1 (lab folder).
- **Run:**
```bash
kubectl --context $KCTX -n agentgateway-system scale deploy/x2-opa --replicas=0
kubectl --context $KCTX -n agentgateway-system wait pod -l app=x2-opa --for=delete --timeout=60s
./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1001"}'   # denied: no decision, fail closed (403)
MCP_URL=$GW_URL/mcp ./scripts/mcp.py eng-dev call records_lookup_customer '{"customer_id":"C-1001"}'
kubectl --context $KCTX -n agentgateway-system scale deploy/x2-opa --replicas=1
```
- **See:** `HTTP 403: authorization failed` on /pdp/mcp, while /mcp still answers. No decision means no call, and only the route that uses the engine is affected.

**8. The hook itself**

- **Go to:** your editor: `gateway/48-ext-authz.yaml`.
- **Point:** policy `x2-pdp-extauth`: `extAuth` with a `backendRef` to the OPA Service, `grpc: {}`, `forwardBody` and `failureMode: FailClosed`, on the `/pdp/mcp` route only.
- **See:** six lines of gateway config; the rules themselves live in the ConfigMap. Any server that speaks the Envoy ext_authz gRPC API (OPA, a Cedar server, your own) plugs in the same way.

## Say

- Keep your policy engine; the gateway enforces its answer on every MCP call.
- The engine sees who is calling (the verified token) and what they are asking for (tool name and arguments).
- The gateway's own team rules, guardrails and On-Behalf-Of still run: the engine adds a check, it does not replace them.
- Policy owners change Rego; platform owners never touch the gateway for it.
- No decision means no call: the route fails closed, and it can be set to fail open per route.
- The decision log is the audit trail of every allow and deny.

## Don't claim

- That an MCP client gets a clean tool error: an ext_authz denial is HTTP 403 before the MCP session, unlike the in-band JSON-RPC error of G7.
- That OPA sees the gateway's MCP fields (target, tool after prefix stripping): it sees the raw HTTP request, so the rules match the prefixed tool name (`records_lookup_customer`).
- That the decision is cached: no `cache` is set here, so OPA is asked on every request, including the handshake.
- That this route uses Cedar: it uses OPA as a stock image. [X3](X3-cedar-policy-engine.md) plugs a Cedar service into the same hook on its own route.
- A gateway-wide PDP: here it is attached to one route; other routes on the same Gateway kept working while OPA was down.
- That the LLM route uses it: `/pdp/v1` for models is not built in this lab.

## Cleanup

```bash
unset MCP_URL
kubectl --context $KCTX -n agentgateway-system delete enterpriseagentgatewaypolicy x2-pdp-extauth x2-pdp-jwt x2-pdp-authz x2-pdp-guardrails x2-pdp-obo --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete httproute x2-pdp-mcp --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete enterpriseagentgatewaybackend x2-pdp-mcp --ignore-not-found
kubectl --context $KCTX -n agentgateway-system delete deploy/x2-opa svc/x2-opa cm/x2-opa-policy --ignore-not-found
```

<!-- nav:start -->
[All modules](README.md) · [Platform](README.md#platform) · Previous: [X1](X1-extension-points.md) · Next: [X3](X3-cedar-policy-engine.md)
<!-- nav:end -->
