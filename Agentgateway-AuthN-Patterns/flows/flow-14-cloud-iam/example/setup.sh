#!/usr/bin/env bash
# Flow 14 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
# Needs an AWS account: SKIPs (exit 78) unless AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_REGION are set.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
require_env AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_REGION
trap pf_stop_all EXIT
STS_URL="https://sts.${AWS_REGION}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"

step "1. Base: cluster, agentgateway, Keycloak (callers of the STS route must sign in)"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Without the gateway, AWS refuses an unsigned call"
expect_code "unsigned call to AWS STS is refused (400 or 403)" "400|403" -H 'Accept: application/json' "$STS_URL"

step "3. The gateway's AWS credential, as a Secret"
K create namespace flow-14 --dry-run=client -o yaml | K apply -f - >/dev/null
SECRET_ARGS=(--from-literal=accessKey="$AWS_ACCESS_KEY_ID" --from-literal=secretKey="$AWS_SECRET_ACCESS_KEY")
[ -n "${AWS_SESSION_TOKEN:-}" ] && SECRET_ARGS+=(--from-literal=sessionToken="$AWS_SESSION_TOKEN")
K -n flow-14 create secret generic aws-creds "${SECRET_ARGS[@]}" --dry-run=client -o yaml | K apply -f - >/dev/null \
  && pass "secret flow-14/aws-creds created" || fail "secret flow-14/aws-creds created"

step "4. STS backend, route, SigV4 policy and caller policy"
"$HERE/render.sh" | K apply -f -
wait_route flow-14 flow-14
wait_policy flow-14 flow-14-aws
wait_policy flow-14 flow-14-caller

DEMO="$GW_URL/flow-14/sts?Action=GetCallerIdentity&Version=2011-06-15"
step "5. The route is not an open signing proxy"
expect_code "call without a caller token is refused (401)" 401 -H 'Accept: application/json' "$DEMO"
TOKEN="$(kc_token alice)" || die "no token from Keycloak"
AUTH=(-H "Authorization: Bearer $TOKEN" -H 'Accept: application/json')
expect_code "another STS action is refused (403)" 403 "${AUTH[@]}" \
  "$GW_URL/flow-14/sts?Action=GetSessionToken&Version=2011-06-15"
expect_code "extra query parameters are refused (403)" 403 "${AUTH[@]}" "$DEMO&DurationSeconds=900"
expect_code "POST is refused (403)" 403 "${AUTH[@]}" -X POST --data 'Action=GetCallerIdentity&Version=2011-06-15' "$GW_URL/flow-14/sts"
expect_code "another path under the route is refused (403)" 403 "${AUTH[@]}" "$GW_URL/flow-14/sts/x?Action=GetCallerIdentity&Version=2011-06-15"

step "6. The demo call through the gateway, with a caller token and no AWS credential from the caller"
# The first call pays for credential setup; expect_code retries for up to 90 s.
expect_code "signed call through the gateway is accepted (200)" 200 "${AUTH[@]}" "$DEMO"
R="$(curl -s -m 30 "${AUTH[@]}" "$DEMO")"
ARN="$(printf '%s' "$R" | jq -r '.GetCallerIdentityResponse.GetCallerIdentityResult.Arn // empty' 2>/dev/null)"
[ -n "$ARN" ] || ARN="$(printf '%s' "$R" | sed -n 's:.*<Arn>\(.*\)</Arn>.*:\1:p')"
# The account ID is masked in the output.
expect_match "AWS names the gateway's IAM identity" '^arn:aws[a-z-]*:(iam|sts)::X{12}:' "$(printf '%s' "$ARN" | sed -E 's/::[0-9]{12}:/::XXXXXXXXXXXX:/')"

finish
