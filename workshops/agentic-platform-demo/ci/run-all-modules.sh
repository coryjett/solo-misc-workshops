#!/usr/bin/env bash
# Run every rehearsed module against the running lab, each followed by its own Cleanup, then the
# browser rehearsals. Writes a Markdown report and exits non-zero if anything failed.
#   ci/run-all-modules.sh [report.md]          (from workshops/agentic-platform-demo, after ./reset.sh)
set -uo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"; cd "$DIR"
REPORT="${1:-ci-report.md}"
fails=0
row() { echo "| $1 | $2 | $3 |" >> "$REPORT"; }
# Credentials never reach the CI log: JWTs, virtual keys, bearer values, provider keys, key/token/secret/password
# values after ':' or '=' (JSON quotes too), URL userinfo; then any line still holding a JWT is dropped. GNU sed (CI).
redact() {
  sed -E -e 's/eyJ[A-Za-z0-9._-]+/***/g' -e 's/vk-[A-Za-z0-9_-]+/***/g' -e 's/sk-[A-Za-z0-9_-]+/***/g' \
    -e 's/(bearer[[:space:]]+)[^[:space:]",]+/\1***/Ig' \
    -e 's/("?[A-Za-z0-9_-]*(key|token|secret|password)"?[[:space:]]*[:=][[:space:]]*"?)[^",[:space:]]+/\1***/Ig' \
    -e 's#://[^/@[:space:]:]+:[^/@[:space:]]+@#://***:***@#g' | grep -v 'eyJ'
}
{ echo "## Modules"; echo; echo "| Module | Result | Detail |"; echo "|---|---|---|"; } > "$REPORT"

for f in modules/[A-Z][0-9]*-*.md; do
  id="$(basename "$f" | cut -d- -f1)"
  [ "$id" = "S0" ] && continue
  grep -q '^\*\*Status:\*\* draft' "$f" && { row "$id" "skipped" "draft card"; continue; }
  out="$(./modules/run-module.sh "$id" 2>&1)"; rc=$?
  summary="$(echo "$out" | grep -oE "${id}: [0-9]+ commands, [0-9]+ non-zero exits" | tail -1)"
  if echo "$summary" | grep -qE ' 0 non-zero exits' && [ $rc -eq 0 ]; then res="pass"; else res="FAIL"; fails=$((fails+1)); fi
  # UI-only cards run no commands here (their browser rehearsal does the steps and its own cleanup).
  if ! echo "$summary" | grep -q ' 0 commands' && grep -q '^## Cleanup' "$f" && sed -n '/^## Cleanup/,$p' "$f" | grep -q '```bash'; then
    cout="$(./modules/run-module.sh "$id" --cleanup 2>&1)"
    echo "$cout" | grep -qE ' 0 non-zero exits' || { res="$res, cleanup FAIL"; fails=$((fails+1)); }
  fi
  row "$id" "$res" "${summary:-no commands}"
  # Each module's output in a collapsed group, so a pass can be read too (credentials redacted).
  echo "::group::$id output"; echo "$out" | redact; echo "::endgroup::"
  [ "$res" = "pass" ] || { echo "----- $id output -----"; echo "$out" | redact | tail -40; }
done

{ echo; echo "## Browser rehearsals"; echo; } >> "$REPORT"
for r in kagent registry; do
  out="$(cd modules/rehearse && node "$r.mjs" 2>&1)"; rc=$?
  { echo "### $r.mjs"; echo; echo '```'; echo "$out" | grep -E '^(PASS|FAIL|RESULT)'; echo '```'; echo; } >> "$REPORT"
  [ $rc -eq 0 ] || { fails=$((fails+1)); echo "----- $r.mjs -----"; echo "$out" | redact | tail -40; }
done
# The kagent rehearsal leaves K6's egress policy, K7's agent and K10's evaluations behind; undo them like a presenter would.
./modules/run-module.sh K6 --cleanup >/dev/null 2>&1; ./modules/run-module.sh K7 --cleanup >/dev/null 2>&1
./modules/run-module.sh K10 --cleanup >/dev/null 2>&1

{ echo; [ $fails -eq 0 ] && echo "**Result: all passed**" || echo "**Result: $fails failure(s)**"; } >> "$REPORT"
cat "$REPORT"
exit $(( fails > 0 ))
