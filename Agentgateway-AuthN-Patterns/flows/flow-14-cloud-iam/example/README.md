# Flow 14 example: cloud IAM, the gateway signs as itself

**Shows:** the caller sends no cloud credential. The gateway signs each request to AWS with AWS Signature Version 4 (SigV4), as its own IAM identity.

- Backend: AWS STS `GetCallerIdentity`, which answers with the identity that signed the request.
- Caller: must sign in. The route takes only a valid Keycloak JWT (`jwtAuthentication`), and an `authorization` rule lets through only the one demo call: `GET /flow-14/sts?Action=GetCallerIdentity&Version=2011-06-15`. Anything else is `401` or `403`.
- Why: a route that signs whatever it receives with the gateway's AWS identity is a confused deputy. Any caller who can reach it acts as that identity. Authenticate the caller, allow only the calls the app needs, and give the gateway's identity no more permissions than those calls need.
- Gateway credential: an access key in a Secret. On EKS, leave out `secretRef` and the gateway uses its own role (IRSA or EKS Pod Identity) instead.
- Azure and Google Cloud work the same way with `auth.azure` and `auth.gcp`; this example covers AWS only.
- Tested in CI: only when the AWS secrets are set; otherwise SKIP.

_Unverified: needs an AWS account. The steps follow the API reference and the AWS backend authentication docs; CI has not run them without AWS credentials._

## Prerequisites

- Docker, [kind](https://kind.sigs.k8s.io/), kubectl, helm, curl, jq, python3
- A Solo Enterprise for agentgateway license: `export AGENTGATEWAY_LICENSE_KEY=<key>`
- An AWS access key for an IAM user or role that exists only for this example. Scope it to `sts:GetCallerIdentity` and nothing else: attach only the policy below, with no other policies, groups or permission sets. (AWS answers `GetCallerIdentity` for any identity, so this policy documents intent; the protection is that the identity can do nothing else if the key or the route is misused.)

  ```json
  {
    "Version": "2012-10-17",
    "Statement": [
      { "Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*" }
    ]
  }
  ```

  Never put a broader key (an admin or a shared deployment identity) in `aws-creds`.

  ```sh
  export AWS_ACCESS_KEY_ID=<access key id>
  export AWS_SECRET_ACCESS_KEY=<secret access key>
  export AWS_REGION=us-east-1
  # export AWS_SESSION_TOKEN=<token>   # only for temporary credentials
  ```

- Run the commands from this folder. kind switches your kubectl context to `kind-agw-authn`.

## Steps

1. Create the base: kind cluster `agw-authn`, Solo Enterprise for agentgateway v2026.12.0, the shared Gateway `agw` and Keycloak (the caller signs in with it).

   ```sh
   ../../common/setup-base.sh --keycloak
   ```

   Expected: the last line is `BASE-READY`.

2. In a second terminal, open the port-forwards (Gateway on `localhost:8888`, Keycloak on `localhost:8080`).

   ```sh
   ../../common/port-forward.sh
   ```

   Expected: `Port-forwards running.`

3. Call AWS STS directly, without a signature.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' -H 'Accept: application/json' \
     "https://sts.$AWS_REGION.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
   ```

   Expected: `403` (some regions answer `400`). AWS refuses an unsigned request.

4. Store the gateway's AWS credential in a Secret. The keys are `accessKey`, `secretKey` and, for temporary credentials, `sessionToken`.

   ```sh
   kubectl create namespace flow-14
   kubectl -n flow-14 create secret generic aws-creds \
     --from-literal=accessKey="$AWS_ACCESS_KEY_ID" --from-literal=secretKey="$AWS_SECRET_ACCESS_KEY"
   ```

   Expected: `secret/aws-creds created`.

5. Apply the STS backend, the route `/flow-14/sts`, the SigV4 policy and the caller policy. `render.sh` fills in your region.

   ```sh
   ./render.sh | kubectl apply -f -
   kubectl -n flow-14 get enterpriseagentgatewaypolicy flow-14-aws flow-14-caller
   ```

   Expected: `ACCEPTED True` for `flow-14-aws` and `flow-14-caller`.

   The policy, in short:

   ```yaml
   targetRefs: [ { group: enterpriseagentgateway.solo.io, kind: EnterpriseAgentgatewayBackend, name: aws-sts } ]
   backend:
     auth:
       aws:
         secretRef: { name: aws-creds }   # leave out to use the default AWS SDK chain
         serviceName: sts
         region: us-east-1
   ```

   The caller policy on the route. It runs before the route's URL rewrite, so `request.path` and `request.pathAndQuery` are the caller's own path:

   ```yaml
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
     authorization:
       action: Allow
       policy:
         matchExpressions:
           - "request.method == 'GET' && request.pathAndQuery == '/flow-14/sts?Action=GetCallerIdentity&Version=2011-06-15'"
   ```

6. Call the route without a caller token, then with a token but another STS action.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' \
     "http://localhost:8888/flow-14/sts?Action=GetCallerIdentity&Version=2011-06-15"
   TOKEN=$(curl -s http://localhost:8080/realms/agw/protocol/openid-connect/token \
     -d grant_type=password -d client_id=agw-client -d client_secret=agw-client-secret \
     -d username=alice -d password=alice -d scope=openid | jq -r .access_token)
   curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" \
     "http://localhost:8888/flow-14/sts?Action=GetSessionToken&Version=2011-06-15"
   ```

   Expected: `401`, then `403`. `setup.sh` also checks that extra query parameters, `POST` and other paths under the route get `403`.

7. Make the demo call through the gateway with the caller token and no AWS credential.

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" -H 'Accept: application/json' \
     "http://localhost:8888/flow-14/sts?Action=GetCallerIdentity&Version=2011-06-15" \
     | jq '.GetCallerIdentityResponse.GetCallerIdentityResult | {Arn}'
   ```

   Expected: HTTP 200 and the ARN of the IAM identity behind the access key. The gateway strips the caller's bearer token after it validates it, so AWS sees only the SigV4 signature. The first call can take a few seconds while the gateway sets up its credentials.

## Variants (not run by setup.sh)

- **Allow more calls.** Add one `matchExpressions` entry per call the app needs, each with an exact method, path and query. Never allow the bare route prefix: that turns the gateway back into an open signing proxy.
- **Assume a role first.** Add `assumeRole: { roleArn: arn:aws:iam::<account>:role/<role> }` under `aws`. The gateway's ambient credentials are the source for STS AssumeRole. `sessionNameExpression: jwt.sub` names the session after the caller for CloudTrail.
- **Role chain across accounts.** Use `backend.entAws.assumeRole.chain` with one `roleArn` per hop and an `externalId` where the trust policy asks for one.
- **Azure.** `backend.auth.azure` with a workload identity, a managed identity or a Secret.
- **Google Cloud.** `backend.auth.gcp: {}` for an access token, or type `IdToken` with an `audience`.

## Run it all

```sh
./setup.sh
```

Expected: one `[PASS]` line per check and `RESULT: PASS`. Without the AWS variables it prints `SKIP:` and exits with code 78 before it creates anything.

## Cleanup

```sh
./render.sh | kubectl delete -f -
kubectl delete namespace flow-14
../../common/cleanup.sh   # deletes the whole kind cluster
```

## Docs

- [Cloud providers](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/)
- [AWS](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/aws/)
- [AWS role chaining](https://docs.solo.io/agentgateway/kubernetes/latest/documentation/security/backend-authn/providers/aws-assume-role-chain/)
