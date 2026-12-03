#!/usr/bin/env bash
# L8: a Claude Code apiKeyHelper for this lab. Prints the developer's own Keycloak access token on stdout.
# Claude Code reruns it every CLAUDE_CODE_API_KEY_HELPER_TTL_MS and sends the value on each model call
# (Authorization: Bearer, and x-api-key, which the gateway drops before the provider).
# Lab only: a password grant for a demo user (password = username). With a real IdP use a browser or
# device-code login with refresh (oidc-agent or similar); see workshops/claude-code-llm-via-agw-oidc.
#   L8_USER=eng-dev ./modules/files/l8-keycloak-token.sh
set -euo pipefail
ISSUER="${OIDC_ISSUER:-http://keycloak.localhost:8090/realms/agentregistry-enterprise}"
U="${L8_USER:-eng-dev}"
curl -sf -X POST "$ISSUER/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=are-cli \
  --data-urlencode "username=$U" --data-urlencode "password=${L8_PASSWORD:-$U}" -d scope=openid |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
