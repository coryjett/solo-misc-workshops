#!/usr/bin/env bash
# Flow 01 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo backend, route and JWT policy"
apply_echo flow-01
K apply -f "$HERE/flow.yaml"
wait_route flow-01 flow-01
wait_policy flow-01 flow-01-jwt

step "3. No token"
expect_code "no token is refused (401)" 401 "$GW_URL/flow-01/hello"

step "4. A token that is not a valid JWT"
expect_code "invalid token is refused (401)" 401 -H "Authorization: Bearer not.a.jwt" "$GW_URL/flow-01/hello"

step "5. Alice signs in and calls with her token"
TOKEN="$(kc_token alice)" || die "no token from Keycloak"
claims "$TOKEN" | jq '{iss, sub, aud, preferred_username}'
expect_code "valid token is accepted (200)" 200 -H "Authorization: Bearer $TOKEN" "$GW_URL/flow-01/hello"
R="$(curl -s -H "Authorization: Bearer $TOKEN" "$GW_URL/flow-01/hello")"
expect_eq "backend got the verified user (x-user)" alice "$(printf '%s' "$R" | jq -r '.headers["x-user"] // "none"')"
expect_eq "backend did not get the bearer token" false "$(printf '%s' "$R" | jq -r '.headers | has("authorization")')"

step "6. A token from another issuer"
# A token signed by a key the gateway does not trust (self-made HS256 token with the right issuer).
FAKE="$(python3 -c 'import base64,json,hmac,hashlib,time
b=lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
h=b({"alg":"HS256","typ":"JWT"}); p=b({"iss":"http://keycloak.keycloak.svc.cluster.local:8080/realms/agw","aud":"agentgateway","sub":"mallory","exp":int(time.time())+600})
s=base64.urlsafe_b64encode(hmac.new(b"guess",(h+"."+p).encode(),hashlib.sha256).digest()).rstrip(b"=").decode(); print(h+"."+p+"."+s)')"
expect_code "forged token is refused (401)" 401 -H "Authorization: Bearer $FAKE" "$GW_URL/flow-01/hello"

finish
