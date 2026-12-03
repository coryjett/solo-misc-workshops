#!/usr/bin/env bash
# Flow 17: prints the flow's manifests for your Entra tenant. Apply with: ./render.sh | kubectl apply -f -
# The gateway validates the user's Entra token at the edge, then runs the Entra on-behalf-of (OBO) exchange in
# the proxy for a token to the downstream API (Microsoft Graph by default). The client secret lives in Secret
# entra-obo-client-secret (README step 4), so no credential is printed here.
# Needs: ENTRA_TENANT_ID, ENTRA_CLIENT_ID (both GUIDs). Optional: ENTRA_OBO_SCOPE.
set -euo pipefail
: "${ENTRA_TENANT_ID:?set ENTRA_TENANT_ID, the tenant ID as a GUID}"
: "${ENTRA_CLIENT_ID:?set ENTRA_CLIENT_ID, the client ID of the middle-tier app as a GUID}"
ENTRA_OBO_SCOPE="${ENTRA_OBO_SCOPE:-https://graph.microsoft.com/User.Read}"
cat <<YAML
# The Entra login endpoint (public cloud), over TLS with the system trust roots.
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayBackend
metadata: { name: entra-login, namespace: flow-17 }
spec:
  static: { host: login.microsoftonline.com, port: 443 }
  policies:
    tls: { sni: login.microsoftonline.com }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: flow-17, namespace: flow-17 }
spec:
  parentRefs: [ { name: agw, namespace: agentgateway-system } ]
  rules:
    - matches: [ { path: { type: PathPrefix, value: /flow-17 } } ]
      backendRefs: [ { name: echo, port: 8080 } ]
---
# Edge: only a v2 Entra access token for the middle-tier app gets in. The preset itself does not validate
# the caller. preserveToken keeps the token in Authorization for the exchange.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: flow-17-jwt, namespace: flow-17 }
spec:
  targetRefs: [ { group: gateway.networking.k8s.io, kind: HTTPRoute, name: flow-17 } ]
  traffic:
    jwtAuthentication:
      mode: Strict
      preserveToken: true
      providers:
        - issuer: https://login.microsoftonline.com/${ENTRA_TENANT_ID}/v2.0
          audiences: [ "${ENTRA_CLIENT_ID}" ]
          jwks:
            remote:
              url: https://login.microsoftonline.com/${ENTRA_TENANT_ID}/discovery/v2.0/keys
              cacheDuration: 5m
---
# Backend: the Entra OBO preset. clientAuth.clientId must equal the aud of the incoming user token.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: flow-17-obo, namespace: flow-17 }
spec:
  targetRefs: [ { group: "", kind: Service, name: echo } ]
  backend:
    entTokenExchange:
      entra:
        tenantId: "${ENTRA_TENANT_ID}"
        scopes: [ "${ENTRA_OBO_SCOPE}" ]
        clientAuth:
          clientId: "${ENTRA_CLIENT_ID}"
          clientSecretRef: { name: entra-obo-client-secret, key: client_secret }
          # or certificateKeyPairRef: { name: entra-obo-cert }   # tls.key and tls.crt
        backendRef: { group: agentgateway.dev, kind: AgentgatewayBackend, name: entra-login }
YAML
