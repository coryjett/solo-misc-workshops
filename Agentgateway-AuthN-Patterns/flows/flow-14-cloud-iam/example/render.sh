#!/usr/bin/env bash
# Flow 14: prints the flow's manifests for your AWS region. Apply with: ./render.sh | kubectl apply -f -
# The gateway signs each request to AWS STS with AWS Signature Version 4, as its own identity
# (the access key in Secret aws-creds). The caller sends no AWS credential at all, but it must sign in:
# the route takes only a valid Keycloak JWT, and only the one demo call (GET GetCallerIdentity), so the
# gateway cannot be used as an open signing proxy for its AWS identity (a confused deputy).
# Needs: AWS_REGION. The Secret is created separately (see README step 3), so no credential is printed here.
set -euo pipefail
: "${AWS_REGION:?set AWS_REGION, for example us-east-1}"
STS_HOST="sts.${AWS_REGION}.amazonaws.com"
cat <<YAML
# The AWS STS regional endpoint, over TLS with the system trust roots.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayBackend
metadata: { name: aws-sts, namespace: flow-14 }
spec:
  static: { host: ${STS_HOST}, port: 443 }
  policies:
    tls: { sni: ${STS_HOST} }
---
# /flow-14/sts?Action=... reaches https://${STS_HOST}/?Action=...
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: flow-14, namespace: flow-14 }
spec:
  parentRefs: [ { name: agw, namespace: agentgateway-system } ]
  rules:
    - matches: [ { path: { type: PathPrefix, value: /flow-14/sts } } ]
      filters:
        - type: URLRewrite
          urlRewrite:
            hostname: ${STS_HOST}
            path: { type: ReplacePrefixMatch, replacePrefixMatch: / }
      backendRefs: [ { group: enterpriseagentgateway.solo.io, kind: EnterpriseAgentgatewayBackend, name: aws-sts } ]
---
# Backend auth: SigV4 with the key in Secret aws-creds (keys accessKey, secretKey, optional sessionToken).
# Leave out secretRef to use the default AWS SDK chain instead (IRSA, EKS Pod Identity, instance profile).
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: flow-14-aws, namespace: flow-14 }
spec:
  targetRefs: [ { group: enterpriseagentgateway.solo.io, kind: EnterpriseAgentgatewayBackend, name: aws-sts } ]
  backend:
    auth:
      aws:
        secretRef: { name: aws-creds }
        serviceName: sts
        region: ${AWS_REGION}
---
# Caller authentication and a narrow allow list on the route. Both run before the URL rewrite, so
# request.path and request.pathAndQuery are the caller's own path (/flow-14/sts?...), not the rewritten one.
# The gateway strips the caller's bearer token after it validates it; AWS only ever sees the SigV4 signature.
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata: { name: flow-14-caller, namespace: flow-14 }
spec:
  targetRefs: [ { group: gateway.networking.k8s.io, kind: HTTPRoute, name: flow-14 } ]
  traffic:
    jwtAuthentication:
      mode: Strict
      providers:
        - issuer: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw
          audiences: [ agentgateway ]
          jwks:
            remote:
              url: http://keycloak.keycloak.svc.cluster.local:8080/realms/agw/protocol/openid-connect/certs
              cacheDuration: 5m
    authorization:
      action: Allow
      policy:
        matchExpressions:
          - "request.method == 'GET' && request.pathAndQuery == '/flow-14/sts?Action=GetCallerIdentity&Version=2011-06-15'"
YAML
