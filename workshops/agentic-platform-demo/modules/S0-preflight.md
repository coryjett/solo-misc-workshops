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

**Needs:** Cluster running (`kind get clusters` shows `agentic-demo`). If Docker or the Mac restarted: `./down.sh && ./up.sh` first (about 15 min).

**Windows:** Solo UI http://localhost:8082 · Registry http://localhost:12121/are/ (admin/admin; Incognito window for eng-dev/eng-dev) · kagent http://localhost:8084 (Keycloak sign-in, same users)

## Steps

- **Go to:** terminal (lab folder, `. ./env.sh` loaded).

```bash
cd ~/Documents/Workspace/Solo/solo-misc-workshops/workshops/agentic-platform-demo
./verify.sh && ./verify-gateway.sh && ./reset.sh
. ./env.sh; clear
```
- Both checks end `ALL-PASS`, then reset puts the lab back to the start.
- **Go to:** Terminal 2, a second terminal tab (the live gateway log many modules use):
```bash
kubectl --context kind-agentic-demo -n agentgateway-system logs deploy/mcp-gateway -f \
  | grep --line-buffered -E 'protocol=(a2a|mcp|llm)'
```

## Say

- Run `./reset.sh` again between back-to-back demos (about 40 seconds).

## Cleanup

None. To return everything to the starting state at any time: `./reset.sh` (about 40 seconds).

<!-- nav:start -->
[All modules](README.md) · [Setup](README.md#setup) · Next: [P1](P1-platform-on-kubernetes.md)
<!-- nav:end -->
