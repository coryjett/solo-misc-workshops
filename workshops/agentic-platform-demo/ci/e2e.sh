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
export LOCAL_LLM_MODEL=${CI_LOCAL_MODEL:-gpt-4.1-mini}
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
diagnose() {  # what the cluster looks like when something failed (no secrets printed)
  echo "::group::diagnostics"
  echo "machine: $(nproc) CPUs, $(free -g | awk '/Mem:/{print $2" GB RAM, "$7" GB available"}')"
  kubectl --context "$KCTX" describe nodes | sed -n '/Allocated resources/,/Events/p'
  kubectl --context "$KCTX" get pods -A -o wide
  for p in $(kubectl --context "$KCTX" get pods -A --no-headers | awk '$4!="Running" && $4!="Completed"{print $1"/"$2}'); do
    echo "--- $p"; kubectl --context "$KCTX" -n "${p%%/*}" describe pod "${p##*/}" | sed -n '/Conditions/,$p' | tail -25
  done
  kubectl --context "$KCTX" get events -A --field-selector type=Warning --sort-by=.lastTimestamp | tail -40
  helm --kube-context "$KCTX" list -A --all
  echo "::endgroup::"
}
# Hosted runners have 4 CPUs and the lab's charts request about that much, so pods sit Pending.
# Create the cluster first, then shrink CPU requests (CI only; limits unchanged), then build the rest.
small_cpu() { ./scripts/00-cluster.sh && kubectl --context "$KCTX" apply -f ci/small-cpu-requests.yaml; }
step "cluster with small CPU requests" small_cpu
step "up.sh (build the lab)" ./up.sh || { fails=$((fails+1)); diagnose; }
if kubectl --context "$KCTX" get ns >/dev/null 2>&1; then
  step "kagent evaluations pod Ready (K10)" kubectl --context "$KCTX" -n kagent wait pod \
    -l app.kubernetes.io/component=agentevals --for=condition=Ready --timeout=180s
  step "verify.sh" ./verify.sh
  step "verify-gateway.sh" ./verify-gateway.sh
  step "reset.sh" ./reset.sh
  step "modules and rehearsals" ci/run-all-modules.sh "$REPORT.modules"
  step "reset.sh after modules" ./reset.sh
  step "verify.sh after reset" ./verify.sh
  [ $fails -eq 0 ] || diagnose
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
