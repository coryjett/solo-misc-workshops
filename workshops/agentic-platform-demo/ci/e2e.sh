#!/usr/bin/env bash
# Full lab test, for CI (a fresh Linux machine): build the lab from scratch, verify it, run every module
# with its cleanup and the browser rehearsals, reset, verify again. Never run on a presenter's laptop.
# Needs: SOLO_LICENSE_KEY and OPENAI_API_KEY in the environment. Version overrides (AGW_VERSION,
# KAGENT_VERSION, ARE_VERSION, KIND_NODE_IMAGE) are picked up by env.sh.
# The "self-hosted" model slot points at a small OpenAI model, so CI depends on no private endpoint.
set -uo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"; cd "$DIR"
: "${SOLO_LICENSE_KEY:?set SOLO_LICENSE_KEY}" "${OPENAI_API_KEY:?set OPENAI_API_KEY}"
TMP="${RUNNER_TEMP:-/tmp}"
umask 077
printf '%s' "$SOLO_LICENSE_KEY" > "$TMP/solo-license.txt"
cat > local.env <<ENV
LICENSE_SOURCE=$TMP/solo-license.txt
export LOCAL_LLM_BASE_URL=https://api.openai.com/v1
export LOCAL_LLM_MODEL=${CI_LOCAL_MODEL:-gpt-4.1-nano}
export LOCAL_LLM_KEY=\$OPENAI_API_KEY
ENV
REPORT="${REPORT:-$DIR/ci-report.md}"
fails=0
step() {  # name, command...
  local name="$1"; shift
  echo "::group::$name"; "$@"; local rc=$?; echo "::endgroup::"
  if [ $rc -eq 0 ]; then echo "| $name | pass |" >> "$REPORT.steps"; else echo "| $name | FAIL |" >> "$REPORT.steps"; fails=$((fails+1)); fi
  return $rc
}
: > "$REPORT.steps"
. ./env.sh >/dev/null 2>&1
echo "Versions: agentgateway $AGW_VERSION, kagent $KAGENT_VERSION, agentregistry $ARE_VERSION, node $KIND_NODE_IMAGE"
step "up.sh (build the lab)" ./up.sh || { fails=$((fails+1)); }
if kubectl --context "$KCTX" get ns >/dev/null 2>&1; then
  step "verify.sh" ./verify.sh
  step "verify-gateway.sh" ./verify-gateway.sh
  step "reset.sh" ./reset.sh
  step "modules and rehearsals" ci/run-all-modules.sh "$REPORT.modules"
  step "reset.sh after modules" ./reset.sh
  step "verify.sh after reset" ./verify.sh
fi
{
  echo "# Lab test: agentgateway $AGW_VERSION, kagent $KAGENT_VERSION, agentregistry $ARE_VERSION"
  echo; echo "| Step | Result |"; echo "|---|---|"; cat "$REPORT.steps"; echo
  [ -f "$REPORT.modules" ] && cat "$REPORT.modules"
} > "$REPORT"
rm -f "$REPORT.steps" "$TMP/solo-license.txt"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$REPORT" >> "$GITHUB_STEP_SUMMARY"
echo "failures: $fails"
exit $(( fails > 0 ))
