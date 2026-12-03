#!/usr/bin/env bash
# L8: live coding-tool token usage per developer, read from the gateway's rate limit store (the counters the
# l8-coding-budgets EnterpriseAgentgatewayBudget compiles to). Usage: modules/files/l8-usage.sh [--reset]
set -euo pipefail
K=(kubectl --context "${KCTX:-kind-agentic-demo}" -n agentgateway-system exec deploy/ext-cache-enterprise-agentgateway --)
if [ "${1:-}" = "--reset" ]; then
  "${K[@]}" sh -c 'n=0; for k in $(redis-cli --scan --pattern "*l8-coding-budgets*"); do redis-cli del "$k" >/dev/null; n=$((n+1)); done; echo "cleared $n L8 budget counters"'
  exit 0
fi
"${K[@]}" sh -c 'redis-cli --scan --pattern "*l8-coding-budgets*" | while IFS= read -r k; do printf "%s\t%s\n" "$(redis-cli get "$k")" "$k"; done' |
python3 -c '
import sys
who = {"00000000-0000-0000-0000-0000000001%02d" % i: u for i, u in [(1, "admin"), (2, "approver"), (3, "eng-dev"), (4, "sales-dev"), (5, "auditor")]}
rows = []
for line in sys.stdin:
    val, key = line.rstrip("\n").split("\t", 1)
    f = dict(p.split("^", 1) for p in key.split("|") if "^" in p)
    subj = f.get("user", "").lstrip("`")
    rows.append((f.get("budget.id", "?").split("/")[-1], who.get(subj, subj), "%s of 200000 tokens today" % val))
print("%-34s %-10s %s" % ("budget", "developer", "used"))
for r in sorted(rows):
    print("%-34s %-10s %s" % r)
if not rows:
    print("(no usage yet)")
'
