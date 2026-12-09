#!/usr/bin/env bash
# Before/after request check for part 01.
# Sends the same MCP requests for every user token and prints a stable text summary.
# Run it before the migration and after each cutover, then diff the two outputs.
#
# Inputs (environment):
#   CHECK_URL         Full MCP URL that clients use, for example https://agents.example.internal/mcp
#   TOKENS_DIR        Directory with one access token per file, named <user-label>.jwt (chmod 600, never commit)
#   CHECK_TOOL        A tool that some users may call and others may not
#   CHECK_TOOL_ARGS   JSON arguments for CHECK_TOOL (default {})
#   CHECK_CONNECT_TO  Optional. Send to this address (or address:port) instead of the DNS answer,
#                     for example the canary Gateway's load balancer hostname or IP.
#                     The Host header and TLS SNI stay the hostname from CHECK_URL.
#
# Output: one block per user, plus one anonymous block. Tokens are never printed.
set -euo pipefail

: "${CHECK_URL:?set CHECK_URL}"
: "${TOKENS_DIR:?set TOKENS_DIR}"
: "${CHECK_TOOL:?set CHECK_TOOL}"
if [ -z "${CHECK_TOOL_ARGS:-}" ]; then CHECK_TOOL_ARGS='{}'; fi
PROTO="2025-06-18"

host="$(printf '%s' "$CHECK_URL" | sed -E 's#^[a-z]+://([^/:]+).*#\1#')"
connect=()
if [ -n "${CHECK_CONNECT_TO:-}" ]; then
  case "$CHECK_CONNECT_TO" in
    *:*) target="$CHECK_CONNECT_TO" ;;        # address:port
    *)   target="${CHECK_CONNECT_TO}:" ;;     # address only, keep the URL port
  esac
  connect=(--connect-to "${host}::${target}")
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# post <token-file or empty> <session-id or empty> <json body>
# Writes the response body to $work/body and headers to $work/headers, prints the HTTP status.
post() {
  local tokfile="$1" session="$2" body="$3"
  local args=(-sS ${connect[@]+"${connect[@]}"} -o "$work/body" -D "$work/headers" -w '%{http_code}'
    -H 'Content-Type: application/json'
    -H 'Accept: application/json, text/event-stream'
    -H "MCP-Protocol-Version: ${PROTO}")
  if [ -n "$tokfile" ]; then
    # Read the token from a file into a header file, so it never appears in the process list.
    printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' < "$tokfile")" > "$work/auth"
    args+=(-H "@$work/auth")
  fi
  if [ -n "$session" ]; then
    args+=(-H "Mcp-Session-Id: ${session}")
  fi
  curl "${args[@]}" --data "$body" "$CHECK_URL" || true
}

# The JSON-RPC message in the last response, from plain JSON or from an SSE stream.
message() {
  if grep -q '^data:' "$work/body" 2>/dev/null; then
    sed -n 's/^data: *//p' "$work/body" | tail -n 1
  else
    cat "$work/body"
  fi
}

check_user() {
  local label="$1" tokfile="$2" status session

  echo "## user=${label}"
  status="$(post "$tokfile" "" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"'"$PROTO"'","capabilities":{},"clientInfo":{"name":"poc-check","version":"1"}}}')"
  echo "initialize: http=${status}"
  if [ "${status:0:1}" != "2" ]; then
    echo
    return
  fi
  session="$(grep -i '^mcp-session-id:' "$work/headers" | head -n 1 | cut -d: -f2- | tr -d ' \r\n' || true)"
  post "$tokfile" "$session" '{"jsonrpc":"2.0","method":"notifications/initialized"}' > /dev/null

  status="$(post "$tokfile" "$session" '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')"
  echo "tools/list: http=${status} tools=$(message | jq -r '[.result.tools[]?.name] | sort | join(",")' 2>/dev/null || echo '?')"

  status="$(post "$tokfile" "$session" '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"'"$CHECK_TOOL"'","arguments":'"$CHECK_TOOL_ARGS"'}}')"
  echo "tools/call ${CHECK_TOOL}: http=${status} $(message | jq -r 'if .error then "error=\(.error.code)" elif .result.isError then "toolError" else "ok" end' 2>/dev/null || echo 'unparsed')"
  echo
}

for f in "$TOKENS_DIR"/*.jwt; do
  [ -e "$f" ] || continue
  check_user "$(basename "$f" .jwt)" "$f"
done
check_user "anonymous" ""
