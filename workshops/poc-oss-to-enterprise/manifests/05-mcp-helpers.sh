# Parts 05 and 06. Small curl helpers for MCP over Streamable HTTP. Source this file: . manifests/05-mcp-helpers.sh
# Works in bash and zsh. Needs GW_URL. Each function takes the bearer token first, then the MCP path (default /mcp).

_mcp_post() {  # token path sid body
  curl -s "${GW_URL}$2" \
    -H "Authorization: Bearer $1" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -H 'MCP-Protocol-Version: 2025-06-18' \
    -H "Mcp-Session-Id: $3" \
    -d "$4"
}

mcp_session() {  # prints the session ID for a new session
  local token="$1" path="${2:-/mcp}" sid
  sid=$(curl -s -D - -o /dev/null "${GW_URL}${path}" \
    -H "Authorization: Bearer ${token}" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"poc-curl","version":"1.0"}}}' \
    | awk 'tolower($1)=="mcp-session-id:" {print $2}' | tr -d '\r')
  _mcp_post "$token" "$path" "$sid" '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null
  echo "$sid"
}

_mcp_json() { sed 's/^data: //' | grep '^{' | tail -1; }   # works for JSON and SSE responses

mcp_tools() {  # token [path]: one tool name per line
  local path="${2:-/mcp}" sid
  sid=$(mcp_session "$1" "$path")
  _mcp_post "$1" "$path" "$sid" '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
    | _mcp_json | jq -r '.result.tools[].name' | sort
}

mcp_call() {  # token path tool [json-arguments]: prints the JSON-RPC response
  local sid args="${4:-}"
  [ -n "$args" ] || args='{}'
  sid=$(mcp_session "$1" "$2")
  _mcp_post "$1" "$2" "$sid" \
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"$3\",\"arguments\":${args}}}" \
    | _mcp_json
}
