#!/usr/bin/env bash
# Flow 22: prints the flow's manifests for your identity provider (IdP) and resource authorization server (RAS).
# Apply with: ./render.sh | kubectl apply -f -
# The gateway validates the user's OIDC ID token, then makes two exchanges per backend call: RFC 8693 at the IdP
# for an ID-JAG bound to the RAS, and RFC 7523 jwt-bearer at the RAS for an access token. The two client secrets
# live in Secrets xaa-idp-client and xaa-ras-client (README step 4), so no credential is printed here.
# Needs: XAA_ISSUER XAA_JWKS_URL XAA_CLIENT_ID XAA_IDP_TOKEN_URL XAA_RAS_TOKEN_URL XAA_RAS_CLIENT_ID XAA_AUDIENCE
# Optional: XAA_SCOPES (space separated), XAA_NO_ACCESS_TOKEN_SCOPE=1 (send no scope on the RAS leg)
set -euo pipefail
for v in XAA_ISSUER XAA_JWKS_URL XAA_CLIENT_ID XAA_IDP_TOKEN_URL XAA_RAS_TOKEN_URL XAA_RAS_CLIENT_ID XAA_AUDIENCE; do
  [ -n "${!v:-}" ] || { echo "set $v" >&2; exit 1; }
done
SCOPES=""
if [ -n "${XAA_SCOPES:-}" ]; then
  SCOPES="        scopes: [ $(printf '"%s", ' $XAA_SCOPES | sed 's/, $//') ]"
fi
AT_SCOPES=""
[ "${XAA_NO_ACCESS_TOKEN_SCOPE:-}" = 1 ] && AT_SCOPES="        accessTokenScopes: []"
cat <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: flow-22, namespace: flow-22 }
spec:
  parentRefs: [ { name: agw, namespace: agentgateway-system } ]
  rules:
    - matches: [ { path: { type: PathPrefix, value: /flow-22 } } ]
      backendRefs: [ { name: echo, port: 8080 } ]
---
# Edge: only a valid OIDC ID token from the IdP, issued to the gateway's client, gets in.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: flow-22-jwt, namespace: flow-22 }
spec:
  targetRefs: [ { group: gateway.networking.k8s.io, kind: HTTPRoute, name: flow-22 } ]
  traffic:
    jwtAuthentication:
      mode: Strict
      providers:
        - issuer: "${XAA_ISSUER}"
          audiences: [ "${XAA_CLIENT_ID}" ]
          jwks:
            remote:
              url: "${XAA_JWKS_URL}"
              cacheDuration: 5m
---
# Backend: the two-leg Cross App Access exchange. The JWT policy strips the ID token from Authorization,
# so the subject is read from the validated token instead.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: flow-22-xaa, namespace: flow-22 }
spec:
  targetRefs: [ { group: "", kind: Service, name: echo } ]
  backend:
    auth:
      crossAppAccess:
        identityProvider:
          url: "${XAA_IDP_TOKEN_URL}"
          clientAuth:
            clientId: "${XAA_CLIENT_ID}"
            method: ClientSecretBasic
            secretRef: { name: xaa-idp-client, key: clientSecret }
        resourceAuthorizationServer:
          url: "${XAA_RAS_TOKEN_URL}"
          clientAuth:
            clientId: "${XAA_RAS_CLIENT_ID}"
            method: ClientSecretBasic
            secretRef: { name: xaa-ras-client, key: clientSecret }
        audience: "${XAA_AUDIENCE}"
${SCOPES}
${AT_SCOPES}
        subjectToken:
          source: { expression: jwt.rawToken.unredacted() }
YAML
