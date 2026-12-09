# Part 13. Compare what each tool mode puts in front of the model. Source after 05-mcp-helpers.sh:
#   . manifests/05-mcp-helpers.sh; . manifests/13-measure.sh; cm_compare "$DEV_TOKEN"
# Prints, per mode: number of tools on tools/list, bytes of the tools/list result, and an estimate of
# tokens (bytes / 4, a rough rule of thumb, not a tokenizer).

cm_list() {  # token path: prints the tools/list result JSON
  local sid
  sid=$(mcp_session "$1" "$2")
  _mcp_post "$1" "$2" "$sid" '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | _mcp_json
}

cm_compare() {  # token
  printf '%-12s %6s %9s %10s\n' mode tools bytes "~tokens"
  for m in standard search code codesearch; do
    local out tools bytes
    out=$(cm_list "$1" "/cm/$m")
    tools=$(jq '.result.tools | length' <<<"$out")
    bytes=$(jq -c '.result.tools' <<<"$out" | wc -c | tr -d ' ')
    printf '%-12s %6s %9s %10s\n' "$m" "$tools" "$bytes" "$((bytes / 4))"
  done
}

cm_api() {  # token: prints the typed JavaScript API that Code mode puts in the run_code description
  cm_list "$1" /cm/code | jq -r '.result.tools[] | select(.name=="run_code") | .description'
}

cm_run() {  # token javascript: runs one script through run_code and prints the result
  local args
  args=$(jq -nc --arg code "$2" '{code: $code}')
  mcp_call "$1" /cm/code run_code "$args" | jq '.result.structuredContent // .result // .error'
}
