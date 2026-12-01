# S0 · Pre-flight (do before every demo)

<!-- nav:start -->
[All modules](README.md) · [Setup](README.md#setup) · Next: [P1](P1-platform-on-kubernetes.md)
<!-- nav:end -->

**Area:** Setup

## Framing

- Done before the call, not in front of the audience.
- Opening line once you share: everything today runs on one lab you could rebuild yourself.
- Next: the environment diagram, then your first module.

**Proves:** The environment is healthy and in its starting state.

**Needs:** Cluster running (`kind get clusters` shows `agentic-demo`). If Docker or the Mac restarted: `./scripts/down.sh && ./scripts/up.sh` first (about 15 min).

**Windows:** Solo UI http://localhost:8082 · Registry http://localhost:12121/are/ (admin/admin; Incognito window for eng-dev/eng-dev) · kagent http://localhost:8084 (Keycloak sign-in, same users)

## Steps

**1. Check and reset the lab**

- **Go to:** Terminal 1 (lab folder).
- **Run:**
```bash
cd ~/Documents/Workspace/Solo/solo-misc-workshops/workshops/agentic-platform-demo
./scripts/verify.sh && ./scripts/verify-gateway.sh && ./scripts/reset.sh
. ./scripts/env.sh; clear
```
- **See:** both checks end `ALL-PASS`, then reset puts the lab back to the start.

**2. Start the live log**

- **Go to:** Terminal 2 (live log), a second terminal tab in the lab folder.
- **Run:**
```bash
kubectl --context kind-agentic-demo -n agentgateway-system logs deploy/mcp-gateway -f \
  | grep --line-buffered -E 'protocol=(a2a|mcp|llm)'
```
- **See:** one line per gateway call. Leave it running; many modules point at it.

**3. Open the two browser windows**

- **Go to:** a normal Chrome window at http://localhost:8084.
- **Type:** `admin` / `admin` on the Keycloak page. This is the **admin window** (K6, K7, K8, K9).
- **Go to:** an incognito window (Cmd+Shift+N) at http://localhost:8084.
- **Type:** `eng-dev` / `eng-dev`. This is the **eng-dev window** (K1 to K5).
- **See:** both on the kagent home page, each with its own user at the bottom of the left menu. All incognito windows share one sign-in, so two users at once is the limit; other users borrow the eng-dev window.

## Say

- Everything today runs on one lab you could rebuild yourself.
- Between back-to-back demos, run `./scripts/reset.sh` again (about 40 seconds).

## Cleanup

None. To return everything to the starting state at any time: `./scripts/reset.sh` (about 40 seconds).

<!-- nav:start -->
[All modules](README.md) · [Setup](README.md#setup) · Next: [P1](P1-platform-on-kubernetes.md)
<!-- nav:end -->
