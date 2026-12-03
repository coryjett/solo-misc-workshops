#!/usr/bin/env bash
# Flow 16 (Okta preset): prints the flow's manifests for your Okta org. Apply with: ./render.sh | kubectl apply -f -
# The gateway validates the user's Okta access token at the edge, then exchanges it at the same Okta custom
# authorization server (on-behalf-of token exchange, RFC 8693) for a token scoped to the backend. The client
# secret lives in Secret okta-client (README step 4), so no credential is printed here.
# Needs: OKTA_DOMAIN, OKTA_AUTH_SERVER_ID, OKTA_CLIENT_ID. Optional: OKTA_AUDIENCE, OKTA_SCOPE.
set -euo pipefail
: "${OKTA_DOMAIN:?set OKTA_DOMAIN, for example your-org.okta.com (no https://)}"
: "${OKTA_AUTH_SERVER_ID:?set OKTA_AUTH_SERVER_ID, the ID of the custom authorization server}"
: "${OKTA_CLIENT_ID:?set OKTA_CLIENT_ID, the client ID of the API Services app of the gateway}"
OKTA_AUDIENCE="${OKTA_AUDIENCE:-api://agentgateway-backend}"
OKTA_SCOPE="${OKTA_SCOPE:-backend.read}"
ISSUER="https://${OKTA_DOMAIN}/oauth2/${OKTA_AUTH_SERVER_ID}"
cat <<YAML
# Okta's token endpoint, over TLS with the system trust roots. The preset adds /oauth2/<authServerId>/v1/token.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayBackend
metadata: { name: okta, namespace: flow-16 }
spec:
  static: { host: ${OKTA_DOMAIN}, port: 443 }
  policies:
    tls: { sni: ${OKTA_DOMAIN} }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: flow-16, namespace: flow-16 }
spec:
  parentRefs: [ { name: agw, namespace: agentgateway-system } ]
  rules:
    - matches: [ { path: { type: PathPrefix, value: /flow-16 } } ]
      backendRefs: [ { name: echo, port: 8080 } ]
---
# Edge: only a valid Okta access token from this authorization server gets in. The preset itself does not
# validate the caller. preserveToken keeps the token in Authorization for the exchange.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: flow-16-jwt, namespace: flow-16 }
spec:
  targetRefs: [ { group: gateway.networking.k8s.io, kind: HTTPRoute, name: flow-16 } ]
  traffic:
    jwtAuthentication:
      mode: Strict
      preserveToken: true
      providers:
        - issuer: ${ISSUER}
          audiences: [ "${OKTA_AUDIENCE}" ]
          jwks:
            remote:
              url: ${ISSUER}/v1/keys
              cacheDuration: 5m
---
# Backend: exchange the user's token at Okta for one with the backend's audience and scope.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: flow-16-okta, namespace: flow-16 }
spec:
  targetRefs: [ { group: "", kind: Service, name: echo } ]
  backend:
    entTokenExchange:
      okta:
        authServerId: ${OKTA_AUTH_SERVER_ID}
        audience: "${OKTA_AUDIENCE}"
        scopes: [ "${OKTA_SCOPE}" ]
        clientAuth:
          clientId: ${OKTA_CLIENT_ID}
          secretRef: { name: okta-client }     # key clientSecret
          authMethod: ClientSecretBasic
        backendRef: { group: enterpriseagentgateway.solo.io, kind: EnterpriseAgentgatewayBackend, name: okta }
YAML
