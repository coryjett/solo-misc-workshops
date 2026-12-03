# G4 · Token flow: on-behalf-of, the backend never sees the user's token

<!-- nav:start -->
[All modules](README.md) · [Identity](README.md#identity) · Previous: [G3](G3-mcp-guardrails.md) · Next: [G5](G5-mcp-tool-search.md)
<!-- nav:end -->

**Area:** Identity · **Time:** 6 min

## Framing

- Backends need to know who is acting without handling raw login tokens.
- Passing the user's own credentials to every service spreads them far and wide.
- Next: the backend sees the real user, with a token the gateway issued.

**Proves:** The user's identity reaches the backend, but as a short-lived token the gateway issued, not the raw sign-in token. Variant: the same exchange at your own external token service (RFC 8693) that returns an opaque token, which the backend resolves by introspection.

**Needs:** [S0](S0-preflight.md). Step 3 uses a separate path, localhost:8081/opaque/mcp, with the same team rules and guardrails as /mcp; a lab built before it needs `./scripts/01-keycloak.sh`, `./scripts/02-tools.sh` and `./scripts/04-gateway-config.sh` once.

## Steps

**1. Ask the tool who is calling**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
export MCP_URL=$GW_URL/frontdoor/mcp
./scripts/mcp.py sales-dev call workiq_whoami '{}'
```
- **See:** the caller is sales-dev, `token issued by enterprise-agentgateway...:7777`. The token comes from the gateway's token service, not the IdP.

**2. Then in the UI**

- **Go to:** Terminal 1 (lab folder).
- **Run:** `./scripts/inspector.sh sales-dev http://localhost:8081/frontdoor/mcp`
- **Go to:** MCP Inspector (http://127.0.0.1:6274).
- **Click:** **Connect**
- Run `workiq_whoami` (no arguments).
- **See:** the same answer as step 1: caller sales-dev, token issued by the gateway's token service.
- **Go to:** Solo UI (http://localhost:8082).
- **See:** `frontdoor-mcp-obo` under **Policies**. The on-behalf-of policy.

**3. Variant: your own token service, with opaque tokens**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
MCP_URL=$GW_URL/mcp ./scripts/mcp.py eng-dev call records_whoami '{}'
MCP_URL=$GW_URL/opaque/mcp ./scripts/mcp.py eng-dev call records_whoami '{}'
kubectl --context kind-agentic-demo -n demo-tools logs deploy/g4-external-sts --tail=4
```
- **See:** on /mcp, `token issued by enterprise-agentgateway...:7777`: a JWT from the built-in token service. On /opaque/mcp, `eng-dev (sub ...); opaque token (64 characters, not a JWT), resolved by introspection: issued by http://g4-external-sts...`. The log shows `exchange: user eng-dev ... issued opaque token` and `introspect: ... active, user eng-dev`.
- **Point:** `gateway/55-external-sts.yaml`, policy `g4-opaque-token-exchange`: `backend.auth.oauthTokenExchange`, grant `TokenExchange`, pointed at the external service with the gateway's own client credentials.

## Say

- Three hops: sign in to the IdP (Keycloak here; Entra, Okta or Ping in production), the gateway validates, then exchanges the token (RFC 8693).
- The backend gets a token for the same user, never the original.
- Variant: the exchange can happen at a token service you already run. The gateway sends it the user's token as an RFC 8693 request; whatever comes back, a JWT or an opaque handle, goes to the backend.
- Opaque tokens carry nothing readable: the backend asks the issuer (introspection, RFC 7662) on every call. One network hop more, and revocation takes effect at once.
- Same team rules and masking on /opaque/mcp as on /mcp: a second exchange path is not a way around policy.

## Don't claim

- An exchange performed by the customer's IdP (for example Entra's OBO grant) is not shown here: offer a working session on their tenant.
- That the external service is a product: `g4-external-sts` is a small stand-in in the lab (tokens in memory, demo client secrets). Keycloak issues JWTs, not opaque tokens, so it does not play this part.

## Cleanup

None: this module only reads or calls things; it leaves no state behind.

<!-- nav:start -->
[All modules](README.md) · [Identity](README.md#identity) · Previous: [G3](G3-mcp-guardrails.md) · Next: [G5](G5-mcp-tool-search.md)
<!-- nav:end -->
