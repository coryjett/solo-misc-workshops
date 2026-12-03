#!/usr/bin/env bash
# Flow 10 example, non-interactive: the same steps as README.md, then PASS/FAIL checks.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/../../common/lib.sh"
trap pf_stop_all EXIT

step "1. Base: cluster, agentgateway, Keycloak"
"$COMMON_DIR/setup-base.sh" --keycloak || die "base setup failed"
pf_gateway; pf_keycloak

step "2. Echo backend, OPA, route, JWT and ext_authz policy"
apply_echo flow-10
K apply -f "$HERE/flow.yaml"
K -n flow-10 rollout status deploy/opa --timeout=180s
wait_route flow-10 flow-10
wait_policy flow-10 flow-10-ext-authz

step "3. Public path: OPA allows anyone, on the exact path only"
expect_code "public path is allowed (200)" 200 "$GW_URL/flow-10/public"
R="$(curl -s "$GW_URL/flow-10/public")"
expect_eq "OPA's header reached the backend" opa "$(printf '%s' "$R" | jq -r '.headers["x-authz-by"] // "none"')"
expect_code "path below public is allowed (200)" 200 "$GW_URL/flow-10/public/docs"
expect_code "lookalike path /flow-10/publicX is refused (403)" 403 "$GW_URL/flow-10/publicX"
expect_code "dot segments from public to admin are refused (400 or 403)" "400|403" --path-as-is "$GW_URL/flow-10/public/../admin"
expect_code "encoded dot segments are refused (400 or 403)" "400|403" --path-as-is "$GW_URL/flow-10/public/%2e%2e/admin"

step "4. Admin path: the role comes from the verified token, never from a header"
expect_code "admin path without a token is denied (403)" 403 "$GW_URL/flow-10/admin"
expect_code "spoofed x-role: admin without a token is refused (403)" 403 -H "x-role: admin" "$GW_URL/flow-10/admin"
ALICE="$(kc_token alice)" || die "no token for alice from Keycloak"
BOB="$(kc_token bob)" || die "no token for bob from Keycloak"
claims "$ALICE" | jq '{preferred_username, groups}'
claims "$BOB" | jq '{preferred_username, groups}'
expect_code "bob (no admins group) is denied (403)" 403 -H "Authorization: Bearer $BOB" "$GW_URL/flow-10/admin"
expect_code "bob with spoofed x-role: admin is still denied (403)" 403 \
  -H "Authorization: Bearer $BOB" -H "x-role: admin" "$GW_URL/flow-10/admin"
expect_code "alice (group admins) is allowed (200)" 200 -H "Authorization: Bearer $ALICE" "$GW_URL/flow-10/admin"
R="$(curl -s -H "Authorization: Bearer $ALICE" "$GW_URL/flow-10/admin")"
echo "DEBUG-OPA-INPUT"; K -n flow-10 logs deploy/opa --tail=200 | grep '"Decision Log"' | tail -2 | jq -c '{m: .input.attributes.metadata_context, keys: (.input|keys), akeys: (.input.attributes|keys), path: .input.attributes.request.http.path, hdr: (.input.attributes.request.http.headers|keys)}' 2>&1 | cut -c1-1500
expect_eq "OPA read the user from the verified claims" alice "$(printf '%s' "$R" | jq -r '.headers["x-authz-user"] // "none"')"
expect_code "alice on a lookalike path /flow-10/adminX is refused (403)" 403 -H "Authorization: Bearer $ALICE" "$GW_URL/flow-10/adminX"

step "5. A forged token never reaches OPA as a verified identity"
# Self-signed HS256 token with the right issuer and group: the gateway rejects it before OPA is asked.
FAKE="$(python3 -c 'import base64,json,hmac,hashlib,time
b=lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
h=b({"alg":"HS256","typ":"JWT"}); p=b({"iss":"http://keycloak.keycloak.svc.cluster.local:8080/realms/agw","aud":"agentgateway","sub":"mallory","preferred_username":"mallory","groups":["admins"],"exp":int(time.time())+600})
s=base64.urlsafe_b64encode(hmac.new(b"guess",(h+"."+p).encode(),hashlib.sha256).digest()).rstrip(b"=").decode(); print(h+"."+p+"."+s)')"
expect_code "forged admin token is refused (401)" 401 -H "Authorization: Bearer $FAKE" "$GW_URL/flow-10/admin"

step "6. Fail closed: no OPA, no access"
K -n flow-10 scale deploy/opa --replicas=0
K -n flow-10 wait --for=delete pod -l app=opa --timeout=120s >/dev/null 2>&1
expect_code "with OPA down, even the public path is refused" '403|5[0-9][0-9]' "$GW_URL/flow-10/public"
K -n flow-10 scale deploy/opa --replicas=1

finish
