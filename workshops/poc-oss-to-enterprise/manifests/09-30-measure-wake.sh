#!/usr/bin/env bash
# Part 09: measure how long an agent takes to answer, per turn, across several runs.
# Usage: manifests/09-30-measure-wake.sh <agent> [runs] [idle_seconds]
# Needs: a port-forward to the kagent controller on localhost:8083, plus KCTX, KAGENT_NS,
# GW_URL from env.sh, KAGENT_DEV_TOKEN from part 08, and WORKER_POOL from part 09 step 1.
# Writes wake-<agent>.csv (case,seconds,state) and prints p50/p95 per case.
#   new     first message of a new Session (Actor restored from the Agent's first snapshot)
#   follow  next message in the same Session, sent right away
#   idle    next message in the same Session after idle_seconds
#   model   the same prompt straight to the gateway (no agent): the model's share of each turn
set -euo pipefail
AGENT="$1"; RUNS="${2:-10}"; IDLE="${3:-600}"
PROMPT="Reply with the single word OK."
OUT="wake-${AGENT}.csv"; TMP="$(mktemp)"; trap 'rm -f "$TMP"' EXIT
echo "case,seconds,state" > "$OUT"

send() {  # send <case> [contextId]; appends a row and prints the contextId
  local body secs
  body="$(jq -n --arg t "$PROMPT" --arg id "$(uuidgen)" --arg ctx "${2:-}" \
    '{jsonrpc:"2.0",id:"1",method:"SendMessage",params:{message:({messageId:$id,role:"ROLE_USER",parts:[{text:$t}]}
      + (if $ctx == "" then {} else {contextId:$ctx} end))}}')"
  secs="$(curl -sS -o "$TMP" -w '%{time_total}' -X POST "http://localhost:8083/agents/${KAGENT_NS}/${AGENT}" \
    -H "Authorization: Bearer ${KAGENT_DEV_TOKEN}" -H 'A2A-Version: 1.0' -H 'Content-Type: application/json' -d "$body")"
  echo "$1,${secs},$(jq -r '.result.task.status.state // "ERROR"' "$TMP")" >> "$OUT"
  jq -r '.result.task.contextId // ""' "$TMP"
}

for i in $(seq 1 "$RUNS"); do
  ctx="$(send new)"
  send follow "$ctx" >/dev/null
  curl -sS -o /dev/null -w "model,%{time_total},HTTP_%{http_code}\n" "${GW_URL}/v1/chat/completions" \
    -H "Authorization: Bearer ${KAGENT_DEV_TOKEN}" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg p "$PROMPT" '{model:"auto",messages:[{role:"user",content:$p}]}')" >> "$OUT"
  echo "run $i/$RUNS done"
  if [ "$i" -le 3 ] && [ "$IDLE" -gt 0 ]; then
    echo "idle ${IDLE}s before the idle sample"; sleep "$IDLE"; send idle "$ctx" >/dev/null
  fi
done

python3 - "$OUT" <<'PY'
import csv, statistics, sys
rows = list(csv.DictReader(open(sys.argv[1])))
for case in ("new", "follow", "idle", "model"):
    v = sorted(float(r["seconds"]) for r in rows if r["case"] == case and r["state"] in ("TASK_STATE_COMPLETED", "HTTP_200"))
    bad = sum(1 for r in rows if r["case"] == case) - len(v)
    if not v:
        print(f"{case:7s} no successful samples ({bad} failed)"); continue
    p = lambda q: v[min(len(v) - 1, int(round(q * (len(v) - 1))))]
    print(f"{case:7s} n={len(v):3d} p50={p(0.50):6.2f}s p95={p(0.95):6.2f}s max={v[-1]:6.2f}s failed={bad}")
PY

# Agent Substrate's own view: time from "Actor restoring" to "Actor restored" per turn.
# Only works when Substrate writes Actor events to stdout (no OTLP endpoint set on the substrate release).
kubectl --context "$KCTX" -n "$KAGENT_NS" logs -l "ate.dev/worker-pool=${WORKER_POOL}" --tail=-1 --max-log-requests=20 2>/dev/null \
  | python3 -c '
import json, sys, statistics
from datetime import datetime
start, d = {}, []
for line in sys.stdin:
    try: r = json.loads(line)
    except ValueError: continue
    lab = r.get("labels") or {}
    if lab.get("ate.actor.container.name") or not str(lab.get("ate.template.name", "")).startswith(sys.argv[1] + "-"): continue
    t = datetime.fromisoformat(r["time"][:26].rstrip("Z"))
    a = lab.get("ate.actor.name")
    if r.get("message") == "Actor restoring": start[a] = t
    elif r.get("message") == "Actor restored" and a in start: d.append((t - start.pop(a)).total_seconds())
if d:
    d.sort(); print(f"restore n={len(d)} p50={d[len(d)//2]:.3f}s p95={d[min(len(d)-1, int(0.95*(len(d)-1)+0.5))]:.3f}s")
else:
    print("restore: no Actor restore records found on stdout (Substrate may export them over OTLP)")
' "$AGENT"
