#!/usr/bin/env bash
# One command to build or recover the whole agentic platform demo (safe to rerun after a Mac or Docker restart):
# kind cluster, Keycloak (IdP stand-in), agentregistry Enterprise + arctl, Solo Enterprise for kagent, the demo tool
# servers, agentgateway Enterprise with the governance config, then the catalog seed (reset.sh).
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
"$DIR/scripts/00-cluster.sh" && "$DIR/scripts/01-keycloak.sh" && "$DIR/scripts/02-registry.sh"
"$DIR/deploy/install-kagent.sh" >/dev/null && echo KAGENT-READY
"$DIR/scripts/02-tools.sh" && "$DIR/scripts/03-agentgateway.sh" && "$DIR/scripts/04-gateway-config.sh"
"$DIR/scripts/reset.sh" | tail -3
. "$DIR/scripts/env.sh" >/dev/null
cat <<EOF

Ready.
  agentregistry UI   $ARE_UI_URL/are/          (admin / admin; others: approver, eng-dev, sales-dev, auditor, password = username)
  agentgateway UI    http://localhost:${UI_HOST_PORT}
  kagent UI          http://localhost:${KAGENT_HOST_PORT}   (sign in with the same Keycloak users)
  Keycloak           $KC_URL                   (admin / admin, realm $KC_REALM)
  Gateway            $GW_URL/mcp (platform federated endpoint)   $GW_URL/registry/<server> (registry-published)
                     $GW_URL/v1/chat/completions (LLM)
  ./scripts/verify.sh && ./scripts/verify-gateway.sh     registry + gateway checks
  ./scripts/inspector.sh eng-dev [url]      MCP Inspector as a user
  ./scripts/reset.sh                             back to the pre-demo state (about 40 s)
EOF
