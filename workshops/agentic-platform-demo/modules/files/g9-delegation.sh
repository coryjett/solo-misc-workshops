#!/usr/bin/env bash
# G9: what an agent does before it calls a tool for a user. Three tokens, printed as claims (never raw):
#   1. the user's token from Keycloak, signed in through the research-assistant app. Its may_act claim comes from
#      the user's groups: team-engineering names research-agent, so eng-dev has it and sales-dev does not.
#      The password grant stands in for the app's browser sign-in, as everywhere in this lab.
#   2. the agent's own token: a Kubernetes ServiceAccount token for <agent>
#   3. the delegated token: RFC 8693 exchange at the gateway's built-in STS (subject = 1, actor = 2)
# The STS refuses unless the user token's may_act names the agent. The delegated token is saved to
# .secrets/g9.jwt (gitignored) for ./scripts/mcp.py @.secrets/g9.jwt; a refusal removes it.
# Usage: modules/files/g9-delegation.sh <user> <agent> [--aud <audience>] [--idp <realm>]
#   --aud  ask the STS for another audience (default agentgateway, the one /delegated/mcp accepts)
#   --idp  sign the user in at another Keycloak realm: partner-idp (a second IdP the STS trusts) or
#          untrusted-idp (same users and may_act, but an issuer the STS does not list). Default: the lab realm.
#   <agent> none: no actor token, a plain exchange (the STS token names the user only, no act claim)
set -uo pipefail
DIR="$(cd "$(dirname "$0")/../.." && pwd)"; ENV_QUIET=1 . "$DIR/env.sh" >/dev/null
[ $# -ge 2 ] || { sed -n '2,15p' "$0"; exit 2; }
USER_NAME="$1"; AGENT="$2"; shift 2
AUD=agentgateway; CLIENT=research-assistant; ISSUER="$OIDC_ISSUER"
while [ $# -gt 0 ]; do
  case "$1" in
    --aud) AUD="$2"; shift 2 ;;
    --idp) ISSUER="$KC_URL/realms/$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
OUT="$DIR/.secrets/g9.jwt"
mkdir -p "$DIR/.secrets" && chmod 700 "$DIR/.secrets"
rm -f "$OUT"

# 1. The user signs in (password = username in this lab).
UT="$(curl -s -m 20 -X POST "$ISSUER/protocol/openid-connect/token" -d grant_type=password -d "client_id=$CLIENT" \
  -d client_secret=research-assistant-demo-secret-not-for-prod \
  --data-urlencode "username=$USER_NAME" --data-urlencode "password=$USER_NAME" -d scope=openid |
  python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("access_token") or sys.exit("user sign-in failed: %s" % d))')" || exit 1
# 2. The agent's own identity: a short-lived ServiceAccount token.
AT=""; ACTOR=()
if [ "$AGENT" != none ]; then
  AT="$(kubectl --context "$KCTX" -n "$TOOLS_NS" create token "$AGENT" --duration=10m)" || { echo "no ServiceAccount $AGENT in $TOOLS_NS" >&2; exit 1; }
  ACTOR=(--data-urlencode "actor_token=$AT" -d actor_token_type=urn:ietf:params:oauth:token-type:jwt)
fi

# 3. The exchange, at the STS (in-cluster only: reached through a short port-forward).
PORT="${G9_STS_PORT:-17777}"; PF=""
if ! curl -s -m 2 -o /dev/null "http://127.0.0.1:$PORT/health"; then
  kubectl --context "$KCTX" -n agentgateway-system port-forward svc/enterprise-agentgateway "$PORT:7777" >/dev/null 2>&1 &
  PF=$!
  trap '[ -n "$PF" ] && kill "$PF" 2>/dev/null' EXIT
  for _ in $(seq 1 20); do curl -s -m 2 -o /dev/null "http://127.0.0.1:$PORT/health" && break; sleep 0.5; done
fi
RESP=""
for _ in 1 2 3 4 5; do   # the STS can answer empty, or without the IdP's keys, for a few seconds after a restart
  RESP="$(curl -s -m 20 -X POST "http://127.0.0.1:$PORT/oauth2/token" \
    -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
    --data-urlencode "subject_token=$UT" -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
    ${ACTOR[@]+"${ACTOR[@]}"} \
    --data-urlencode "audience=$AUD")"
  [ -n "$RESP" ] && ! grep -qE 'JWKS not available|no key found' <<< "$RESP" && break
  sleep 2
done

UT="$UT" AT="$AT" RESP="$RESP" OUT="$OUT" CLIENT="$CLIENT" python3 - <<'PY'
import base64, json, os, sys
who = {"00000000-0000-0000-0000-0000000001%02d" % i: u for i, u in [(1, "admin"), (2, "approver"), (3, "eng-dev"), (4, "sales-dev"), (5, "auditor")]}
who.update({"00000000-0000-0000-0000-000000000301": "partner-dev", "00000000-0000-0000-0000-000000000302": "partner-dev",
            "00000000-0000-0000-0000-000000000303": "partner-spoof", "00000000-0000-0000-0000-000000000304": "partner-spoof"})
def claims(t):
    p = t.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
def name(sub):
    return "%s (%s)" % (sub, who[sub]) if sub in who else sub
u, a = claims(os.environ["UT"]), (claims(os.environ["AT"]) if os.environ["AT"] else {"sub": "(none: plain exchange, no actor)"})
print("user token     (Keycloak, client %s)" % os.environ["CLIENT"])
print("  iss      %s" % u.get("iss"))
print("  sub      %s" % name(u.get("sub")))
print("  groups   %s" % u.get("groups"))
print("  may_act  %s" % (json.dumps(u["may_act"]) if "may_act" in u else "(none)"))
print("agent token    (Kubernetes ServiceAccount)")
print("  sub      %s" % a.get("sub"))
try:
    r = json.loads(os.environ["RESP"] or "{}")
except ValueError:
    r = {"error": "unreadable STS answer", "error_description": os.environ["RESP"][:200]}
if not r.get("access_token"):
    print("STS refused: %s: %s" % (r.get("error", "no answer"), r.get("error_description", "")))
    sys.exit(1)
d = claims(r["access_token"])
fd = os.open(os.environ["OUT"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, r["access_token"].encode()); os.close(fd)
print("%s token (gateway STS), saved to .secrets/g9.jwt" % ("delegated" if os.environ["AT"] else "exchanged"))
print("  iss      %s" % d.get("iss"))
print("  sub      %s" % name(d.get("sub")))
print("  act      %s" % json.dumps(d.get("act")))
print("  groups   %s" % d.get("groups"))
print("  aud      %s" % d.get("aud"))
PY
