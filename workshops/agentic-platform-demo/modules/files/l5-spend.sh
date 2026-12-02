#!/usr/bin/env bash
# L5: live budget usage, read from the gateway's rate limit store (the counters EnterpriseAgentgatewayBudget
# compiles to). USD counters are stored in millionths of a dollar. Usage: modules/files/l5-spend.sh [--reset]
set -euo pipefail
K=(kubectl --context "${KCTX:-kind-agentic-demo}" -n agentgateway-system exec deploy/ext-cache-enterprise-agentgateway --)
if [ "${1:-}" = "--reset" ]; then
  "${K[@]}" sh -c 'n=0; for k in $(redis-cli --scan --pattern "*l5-cost-budgets*"); do redis-cli del "$k" >/dev/null; n=$((n+1)); done; echo "cleared $n L5 budget counters"'
  exit 0
fi
"${K[@]}" sh -c 'redis-cli --scan --pattern "*l5-cost-budgets*" | while IFS= read -r k; do printf "%s\t%s\n" "$(redis-cli get "$k")" "$k"; done' |
python3 -c '
import sys
who = {"00000000-0000-0000-0000-0000000001%02d" % i: u for i, u in [(1, "admin"), (2, "approver"), (3, "eng-dev"), (4, "sales-dev"), (5, "auditor")]}
rows = []
for line in sys.stdin:
    val, key = line.rstrip("\n").split("\t", 1)
    f = dict(p.split("^", 1) for p in key.split("|") if "^" in p)
    unit = f.get("budget.unit", "?")
    subj = f.get("user", f.get("model", "")).lstrip("`")
    used = "$%.6f" % (int(val or 0) / 1e6) if unit == "USD" else "%s tokens" % val
    rows.append((f.get("budget.id", "?").split("/")[-1], who.get(subj, subj), used))
print("%-28s %-14s %s" % ("budget", "subject", "used"))
for r in sorted(rows):
    print("%-28s %-14s %s" % r)
if not rows:
    print("(no usage yet)")
'
