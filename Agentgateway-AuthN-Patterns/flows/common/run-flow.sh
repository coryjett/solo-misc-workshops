#!/usr/bin/env bash
# CI runner for one flow example: runs <flow>/example/setup.sh, keeps a redacted log, and writes a
# one-row result (PASS, FAIL or SKIP) plus the flow's check table.
#   run-flow.sh <flow-folder>        e.g. run-flow.sh flow-01-oidc-auth
# Outputs in $OUT (default ./authn-results): <flow>.log, <flow>.md, <flow>.result
# Exit code: 0 for PASS or SKIP, 1 for FAIL.
set -uo pipefail
FLOW="${1:?usage: run-flow.sh <flow-folder>}"
COMMON="$(cd "$(dirname "$0")" && pwd)"
SETUP="$COMMON/../$FLOW/example/setup.sh"
OUT="${OUT:-$PWD/authn-results}"; mkdir -p "$OUT"
export WORK="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/agw-authn-$FLOW"; rm -rf "$WORK"; mkdir -p "$WORK"
: > "$WORK/checks"; export AGW_CHECKS_INIT=1
red() { python3 "$COMMON/redact.py"; }

[ -f "$SETUP" ] || { echo "no $SETUP" >&2; exit 1; }
start=$(date +%s)
# The raw output never reaches the log: it is redacted line by line on its way out.
bash "$SETUP" 2>&1 | red | tee "$OUT/$FLOW.log"
rc=${PIPESTATUS[0]}
secs=$(( $(date +%s) - start ))

case $rc in
  0) status=PASS ;;
  78) status=SKIP ;;
  *) status=FAIL ;;
esac
if [ "$status" = FAIL ]; then
  ( . "$COMMON/lib.sh"; diagnose ) 2>&1 | red > "$OUT/$FLOW.diag.log"
  cat "$OUT/$FLOW.diag.log"
fi

reason=""
[ "$status" = SKIP ] && reason="$(grep -m1 '^SKIP:' "$OUT/$FLOW.log" | cut -c7- )"
[ "$status" = FAIL ] && reason="$(grep -m1 '^\[FAIL\]' "$OUT/$FLOW.log" | cut -c8- | cut -c1-200)"
printf '%s|%s|%s|%s\n' "$FLOW" "$status" "$secs" "$reason" > "$OUT/$FLOW.result"
{
  echo "### $FLOW: $status (${secs}s)"
  [ -n "$reason" ] && echo "$reason"
  if [ -s "$WORK/checks" ]; then
    echo; echo "| Check | Result | Detail |"; echo "|---|---|---|"
    awk -F'|' '{printf "| %s | %s | %s |\n", $2, $1, $3}' "$WORK/checks"
  fi
  echo
} | red > "$OUT/$FLOW.md"
[ "$status" = FAIL ] && exit 1
exit 0
