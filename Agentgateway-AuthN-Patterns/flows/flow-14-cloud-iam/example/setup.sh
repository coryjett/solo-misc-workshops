#!/usr/bin/env bash
# Flow 14 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# Needs an AWS account: SKIPs (exit 78) unless AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_REGION are set.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
require_env AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_REGION
trap pf_stop_all EXIT
STS_URL="https://sts.${AWS_REGION}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"

step "1. Base: cluster and agentgateway (no Keycloak)"
"$COMMON_DIR/setup-base.sh" || die "base setup failed"
pf_gateway

step "2. Without the gateway, AWS refuses an unsigned call"
expect_code "unsigned call to AWS STS is refused (400 or 403)" "400|403" -H 'Accept: application/json' "$STS_URL"

step "3. The gateway's AWS credential, as a Secret"
K create namespace flow-14 --dry-run=client -o yaml | K apply -f - >/dev/null
SECRET_ARGS=(--from-literal=accessKey="$AWS_ACCESS_KEY_ID" --from-literal=secretKey="$AWS_SECRET_ACCESS_KEY")
[ -n "${AWS_SESSION_TOKEN:-}" ] && SECRET_ARGS+=(--from-literal=sessionToken="$AWS_SESSION_TOKEN")
K -n flow-14 create secret generic aws-creds "${SECRET_ARGS[@]}" --dry-run=client -o yaml | K apply -f - >/dev/null \
  && pass "secret flow-14/aws-creds created" || fail "secret flow-14/aws-creds created"

step "4. STS backend, route and SigV4 policy"
"$HERE/render.sh" | K apply -f -
wait_route flow-14 flow-14
wait_policy flow-14 flow-14-aws

step "5. The same call through the gateway, with no credential from the caller"
# The first call pays for credential setup; expect_code retries for up to 90 s.
expect_code "signed call through the gateway is accepted (200)" 200 -H 'Accept: application/json' \
  "$GW_URL/flow-14/sts?Action=GetCallerIdentity&Version=2011-06-15"
R="$(curl -s -m 30 -H 'Accept: application/json' "$GW_URL/flow-14/sts?Action=GetCallerIdentity&Version=2011-06-15")"
ARN="$(printf '%s' "$R" | jq -r '.GetCallerIdentityResponse.GetCallerIdentityResult.Arn // empty' 2>/dev/null)"
[ -n "$ARN" ] || ARN="$(printf '%s' "$R" | sed -n 's:.*<Arn>\(.*\)</Arn>.*:\1:p')"
# The account ID is masked in the output.
expect_match "AWS names the gateway's IAM identity" '^arn:aws[a-z-]*:(iam|sts)::X{12}:' "$(printf '%s' "$ARN" | sed -E 's/::[0-9]{12}:/::XXXXXXXXXXXX:/')"

finish
