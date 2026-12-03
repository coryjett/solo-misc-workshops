# Shared helpers for the flow examples. Source it; do not run it.
# Every kubectl and helm call is pinned to the example cluster's context (kind-agw-authn), so the
# examples never touch any other cluster in your kubeconfig.

COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLOWS_DIR="$(cd "$COMMON_DIR/.." && pwd)"

# Versions. Override any of them in the environment.
export AGW_VERSION="${AGW_VERSION:-v2026.12.0}"
export GATEWAY_API_VERSION="${GATEWAY_API_VERSION:-v1.7.0}"
export KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.36.1}"
export CLUSTER="${CLUSTER:-agw-authn}"
export KCTX="kind-${CLUSTER}"
export AGW_CHARTS="oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts"

# Fixed addresses used by every flow.
export KC_ISSUER="http://keycloak.keycloak.svc.cluster.local:8080/realms/agw"
export KC_LOCAL="http://localhost:8080"        # Keycloak through its port-forward
export GW_URL="http://localhost:8888"          # the shared Gateway through its port-forward
export STS_ISSUER="enterprise-agentgateway.agentgateway-system.svc.cluster.local:7777"

WORK="${WORK:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/agw-authn}"
mkdir -p "$WORK"

K() { kubectl --context "$KCTX" "$@"; }
H() { helm --kube-context "$KCTX" "$@"; }

info() { printf '[INFO] %s\n' "$*"; }
step() { printf '\n=== %s\n' "$*"; }
die()  { printf '[FAIL] %s\n' "$*"; exit 1; }

# A flow that needs an external account stops here, before it creates anything, when the
# account's settings are missing. Exit code 78 means SKIP to the CI runner.
require_env() {
  local missing=()
  for v in "$@"; do [ -n "${!v:-}" ] || missing+=("$v"); done
  if [ ${#missing[@]} -gt 0 ]; then
    printf 'SKIP: this flow needs an external account. Set %s and run again.\n' "${missing[*]}"
    exit 78
  fi
}

# ---- checks ---------------------------------------------------------------------------------
# The check list starts empty once per run (setup-base.sh and the flow's setup.sh share it).
[ -n "${AGW_CHECKS_INIT:-}" ] || { : > "$WORK/checks"; export AGW_CHECKS_INIT=1; }
_rec() { printf '%s|%s|%s\n' "$1" "$2" "$(printf '%s' "${3:-}" | tr '\n|' '  ' | cut -c1-300)" >> "$WORK/checks"
         printf '[%s] %s %s\n' "$1" "$2" "${3:+($(printf '%s' "$3" | tr '\n' ' ' | cut -c1-300))}"; }
pass() { _rec PASS "$1" "${2:-}"; }
fail() { _rec FAIL "$1" "${2:-}"; }

# expect_eq <name> <expected> <actual>
expect_eq() { if [ "$2" = "$3" ]; then pass "$1" "$3"; else fail "$1" "expected '$2', got '$3'"; fi; }
# expect_match <name> <extended regex> <actual>
expect_match() { if printf '%s' "$3" | grep -Eq -- "$2"; then pass "$1" "$(printf '%s' "$3" | cut -c1-200)"; else fail "$1" "no match for /$2/ in: $(printf '%s' "$3" | cut -c1-300)"; fi; }

# http_code <curl args...>: the status code only.
http_code() { curl -s -o /dev/null -w '%{http_code}' -m 20 "$@" || true; }

# expect_code <name> <code regex> <curl args...>: retries for up to 90 s, because a policy takes a few
# seconds to reach the proxy. The check passes as soon as the code matches.
expect_code() {
  local name="$1" want="$2"; shift 2
  local got="" i
  for i in $(seq 1 45); do
    got="$(http_code "$@")"
    printf '%s' "$got" | grep -Eqx -- "$want" && { pass "$name" "HTTP $got"; return 0; }
    sleep 2
  done
  fail "$name" "expected HTTP $want, got $got"; return 1
}

# Summary and exit code: 0 when every check passed.
finish() {
  local n_pass n_fail
  n_pass=$(grep -c '^PASS|' "$WORK/checks" || true); n_fail=$(grep -c '^FAIL|' "$WORK/checks" || true)
  printf '\n=== Result: %s passed, %s failed\n' "$n_pass" "$n_fail"
  if [ "$n_fail" -eq 0 ] && [ "$n_pass" -gt 0 ]; then echo "RESULT: PASS"; exit 0; fi
  echo "RESULT: FAIL"; exit 1
}

# ---- port-forwards ----------------------------------------------------------------------------
# pf <name> <namespace> <svc/name> <local:remote>: a port-forward that restarts itself when it drops
# (it drops whenever the pod behind it restarts). Stopped by pf_stop_all, which setup scripts run on exit.
pf() {
  local name="$1" ns="$2" target="$3" ports="$4"
  pf_stop "$name"
  ( while true; do K -n "$ns" port-forward "$target" "$ports" >/dev/null 2>&1; sleep 1; done ) &
  echo $! > "$WORK/pf-$name.pid"
  local local_port="${ports%%:*}" i
  for i in $(seq 1 60); do (echo > "/dev/tcp/127.0.0.1/$local_port") 2>/dev/null && return 0; sleep 1; done
  info "port-forward $name did not open port $local_port"
}
pf_stop() {
  local f="$WORK/pf-$1.pid"
  [ -f "$f" ] || return 0
  local p; p="$(cat "$f")"; pkill -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; rm -f "$f"
}
pf_stop_all() { local f; for f in "$WORK"/pf-*.pid; do [ -e "$f" ] && pf_stop "$(basename "$f" .pid | sed 's/^pf-//')"; done; return 0; }
pf_gateway()  { pf gateway agentgateway-system svc/agw 8888:8080; }
pf_keycloak() { pf keycloak keycloak svc/keycloak 8080:8080; }

# ---- tokens -----------------------------------------------------------------------------------
# kc_token <user> [client] [secret] [extra curl -d args...]: pass an empty secret for a public client.: an access token from realm agw (password
# grant, which stands in for the app's browser sign-in). The password of each demo user is its name.
kc_token() {
  local user="$1" client="${2:-agw-client}" secret="${3-agw-client-secret}"; shift; shift; shift
  local i t
  for i in $(seq 1 10); do
    t="$(curl -s -m 20 "$KC_LOCAL/realms/agw/protocol/openid-connect/token" \
      -d grant_type=password -d "client_id=$client" ${secret:+-d "client_secret=$secret"} \
      -d "username=$user" -d "password=$user" -d scope=openid "$@" | jq -r '.access_token // empty' 2>/dev/null)"
    [ -n "$t" ] && { printf '%s' "$t"; return 0; }
    sleep 3
  done
  return 1
}
# claims <jwt>: the decoded payload, as JSON.
claims() { python3 -c 'import base64,json,sys
p=sys.argv[1].split(".")[1]; print(json.dumps(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))))' "$1" 2>/dev/null || echo '{}'; }
# jwt_header <jwt>
jwt_header() { python3 -c 'import base64,json,sys
p=sys.argv[1].split(".")[0]; print(json.dumps(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))))' "$1" 2>/dev/null || echo '{}'; }

# ---- MCP over curl ----------------------------------------------------------------------------
# mcp_init <url> [curl args...]: initialize; sets MCP_CODE (HTTP status), MCP_SID and MCP_BODY.
# Call it directly, not in $(...): a subshell would lose MCP_SID.
mcp_init() {
  local url="$1"; shift
  local hdr="$WORK/mcp-headers" out="$WORK/mcp-body" code
  code="$(curl -s -m 30 -D "$hdr" -o "$out" -w '%{http_code}' "$url" "$@" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{"url":{}}},"clientInfo":{"name":"curl","version":"1"}}}' || true)"
  MCP_SID="$(grep -i '^mcp-session-id:' "$hdr" 2>/dev/null | awk '{print $2}' | tr -d '\r' || true)"
  MCP_BODY="$(sed -n 's/^data: //p' "$out")"; [ -n "$MCP_BODY" ] || MCP_BODY="$(cat "$out")"
  MCP_CODE="$code"
}
# mcp_rpc <url> <json body> [curl args...]: one JSON-RPC request in the current session; prints the result JSON.
mcp_rpc() {
  local url="$1" body="$2"; shift 2
  local out
  out="$(curl -s -m 30 "$url" "$@" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    ${MCP_SID:+-H "mcp-session-id: $MCP_SID"} -d "$body" || true)"
  printf '%s' "$out" | grep -q '^data: ' && out="$(printf '%s' "$out" | sed -n 's/^data: //p' | tail -1)"
  printf '%s' "$out"
}
# mcp_whoami <url> [curl args...]: initialize, then call the echo server's whoami tool; prints the tool's JSON.
mcp_whoami() {
  local url="$1"; shift
  mcp_init "$url" "$@"
  [ "$MCP_CODE" = 200 ] || { printf '{"init_status":"%s","body":%s}' "$MCP_CODE" "$(printf '%s' "$MCP_BODY" | head -c 400 | jq -Rs .)"; return 0; }
  mcp_rpc "$url" '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$@" >/dev/null
  mcp_rpc "$url" '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}' "$@" |
    jq -r '.result.content[0].text // .' 2>/dev/null
}

# ---- waits ------------------------------------------------------------------------------------
# wait_policy <namespace> <name>: until the policy reports Accepted=True on every ancestor.
wait_policy() {
  local ns="$1" name="$2" i s
  for i in $(seq 1 60); do
    s="$(K -n "$ns" get enterpriseagentgatewaypolicy "$name" -o jsonpath='{range .status.ancestors[*]}{range .conditions[?(@.type=="Accepted")]}{.status}{" "}{end}{end}' 2>/dev/null)"
    if [ -n "$s" ] && ! printf '%s' "$s" | grep -q False; then pass "policy $ns/$name accepted"; return 0; fi
    sleep 2
  done
  fail "policy $ns/$name accepted" "$(K -n "$ns" get enterpriseagentgatewaypolicy "$name" -o jsonpath='{.status}' 2>&1 | cut -c1-400)"
  return 1
}
# wait_route <namespace> <name>: until the HTTPRoute is accepted by the Gateway.
wait_route() {
  local ns="$1" name="$2" i s
  for i in $(seq 1 60); do
    s="$(K -n "$ns" get httproute "$name" -o jsonpath='{.status.parents[0].conditions[?(@.type=="Accepted")].status}' 2>/dev/null)"
    [ "$s" = True ] && { pass "route $ns/$name accepted"; return 0; }
    sleep 2
  done
  fail "route $ns/$name accepted" "$(K -n "$ns" get httproute "$name" -o jsonpath='{.status}' 2>&1 | cut -c1-400)"
  return 1
}
# apply_echo <namespace>: the echo backend in the flow's namespace.
apply_echo() {
  K create namespace "$1" --dry-run=client -o yaml | K apply -f - >/dev/null
  K -n "$1" apply -f "$COMMON_DIR/manifests/echo.yaml" >/dev/null
  K -n "$1" rollout status deploy/echo --timeout=180s
}

# Diagnostics for a failed run: only the example's own namespaces (agentgateway-system, keycloak, identity-db
# and the flow-* namespaces). run-flow.sh pipes all of it through redact.py before it reaches a log.
diag_namespaces() {
  K get ns -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | grep -E '^(agentgateway-system|keycloak|identity-db|flow-.*)$'
}
diagnose() {
  echo "::group::diagnostics"
  local ns p
  for ns in $(diag_namespaces); do
    echo "--- namespace $ns"
    K -n "$ns" get pods -o wide 2>&1
    K -n "$ns" get events --field-selector type=Warning --sort-by=.lastTimestamp 2>&1 | tail -10
    for p in $(K -n "$ns" get pods --field-selector=status.phase=Pending -o jsonpath='{range .items[*]}{.metadata.name}{" "}{end}' 2>/dev/null); do
      echo "--- pending pod $ns/$p"; K -n "$ns" describe pod "$p" 2>&1 | sed -n '/^Events:/,$p' | tail -8
    done
    for p in $(K -n "$ns" get pods -o jsonpath='{range .items[?(@.status.containerStatuses[0].ready==false)]}{.metadata.name}{" "}{end}' 2>/dev/null); do
      echo "--- not ready pod $ns/$p (log tail)"; K -n "$ns" logs "$p" --tail=15 2>&1
    done
  done
  K get gateway,httproute -A 2>&1 | grep -E '^(NAMESPACE|agentgateway-system|flow-)'
  K get enterpriseagentgatewaypolicy -A -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,STATUS:.status.ancestors[*].conditions[*].message' 2>&1
  echo "--- controller log (tail)"; K -n agentgateway-system logs deploy/enterprise-agentgateway --tail=60 2>&1
  echo "--- proxy log (tail)";      K -n agentgateway-system logs deploy/agw --tail=60 2>&1
  echo "::endgroup::"
}
