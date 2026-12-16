#!/usr/bin/env bash
# Clear kagent's built-in evaluation data (K10): runs, configurations and sets in Postgres, and the
# graded results in ClickHouse. Agents, chats and traces stay. Used by K10's Cleanup and by reset.sh.
# Safe to run when evaluations were never used or are not enabled (missing tables are skipped).
set -uo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"; ENV_QUIET=1 . "$DIR/env.sh" >/dev/null 2>&1
K="kubectl --context $KCTX -n kagent"
if ! $K get deploy kagent-postgresql >/dev/null 2>&1; then echo "kagent not installed; nothing to clear"; exit 0; fi
# Children before parents: run and evaluator point at the configuration, which points at the set.
$K exec deploy/kagent-postgresql -c postgresql -- psql -U postgres -d kagent -qAt -v ON_ERROR_STOP=1 -c "
DO \$\$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['eval_run','eval_evaluator','eval_config','eval_set_item','eval_set'] LOOP
    IF to_regclass('enterprise.' || t) IS NOT NULL THEN EXECUTE 'DELETE FROM enterprise.' || t; END IF;
  END LOOP;
END \$\$;" || { echo "could not clear evaluation sets, configurations and runs" >&2; exit 1; }
if $K get pod kagent-clickhouse-shard0-0 >/dev/null 2>&1; then
  $K exec kagent-clickhouse-shard0-0 -- clickhouse-client -q "TRUNCATE TABLE IF EXISTS kagent.genai_evaluations" \
    || { echo "could not clear evaluation results in ClickHouse" >&2; exit 1; }
fi
echo "evaluations cleared (sets, configurations, runs, results)"
