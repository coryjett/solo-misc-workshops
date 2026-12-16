# K10 · kagent evaluations: score an agent against a known-good run

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K9](K9-kagent-fleet-view.md) · Next: [L1](L1-llm-routing-failover.md)
<!-- nav:end -->

**Area:** Agents · **Time:** 5 min

## Framing

- Agents change with every prompt, model and tool update, and nobody re-checks what they actually do.
- A regression shows up in front of users, not in a test.
- Next: one good conversation becomes the test, and kagent scores new conversations against it from their traces.

**Proves:** kagent scores agent conversations from the traces it already stores: did the agent make the expected tool calls, and is the answer close to a known-good one. No rerun of the agent, no change to it, and the result shows expected and actual side by side.

**Needs:** [S0](S0-preflight.md). The **admin window** and the **eng-dev window**. The lab installs kagent with evaluations on (`deploy/kagent-values.yaml.tmpl`). Four short chats; steps 1, 4 and 6 can use chats from [K2](K2-kagent-same-agent-different-user.md) if they are in the last few minutes.

## Steps

**1. A known-good chat**

- **Go to:** **eng-dev window** (incognito window, signed in as `eng-dev`): left menu **Agents**, **platform-assistant**, **New chat**.
- **Type:** `Look up customer C-1001.`
- **See:** one `records_lookup_customer` call and `Jordan Rivera`. This is the run every later one is measured against.

**2. Save it as an eval set**

- **Go to:** **admin window** (normal window, signed in as `admin`): left menu **Evaluations**.
- **Click:** **Create**, then **Set**.
- **Type:** `c1001-lookup` in **Name**.
- **Click:** **Cases** (it opens on **From traces**, **Whole conversations**, newest first).
- **Click:** the checkbox on the newest `Look up customer C-1001.` row whose answer names `Jordan Rivera`.
- **Click:** **Create eval set**.
- **Click:** the case row.
- **See:** the expected tool call `records_lookup_customer(customer_id=C-1001)` and the expected answer, taken from the trace.

**3. Say what counts as a pass**

- **Go to:** **admin window** (normal window, signed in as `admin`): left menu **Evaluations**.
- **Click:** **Create**, then **Configuration**.
- **Type:** `c1001-tools` in **Name**.
- **Pick:** **Eval set**: `c1001-lookup`
- **Click:** **Evaluators**, then **Add evaluator**.
- **Pick:** `tool_trajectory_avg_score`
- **Type:** `1` in **Score a case must reach** (the tool calls must match exactly).
- **Click:** **Add evaluator**.
- **Pick:** `response_match_score`
- **Type:** `0.5` in its **Score a case must reach** (the answer must be about half the same words).
- **Click:** **Create configuration**.
- **See:** the **Configurations** tab: `c1001-tools` on eval set `c1001-lookup`. Before you save, the form states the strictest bar a case has to clear: 1.00.

**4. A fresh eng-dev chat**

- **Go to:** **eng-dev window** (incognito window, signed in as `eng-dev`): left menu **Agents**, **platform-assistant**, **New chat**.
- **Type:** `Look up customer C-1001.`
- **See:** the same tool call; the answer is worded a little differently.

**5. Score it: pass**

- **Go to:** **admin window** (normal window, signed in as `admin`): left menu **Evaluations**.
- **Click:** **Create**, then **Run**.
- **Pick:** **Eval configuration**: `c1001-tools` (the eval set fills in)
- **Click:** **Conversations to grade**.
- **Click:** the checkbox on the newest `Look up customer C-1001.` row (the step 4 chat, answer names `Jordan Rivera`). One conversation per run.
- **Click:** **Start run**.
- **See:** Pass rate `100`, 2 of 2 graded passed.
- **Click:** the case row.
- **See:** Expected and Actual side by side: the same `records_lookup_customer` call, a response match between about 0.6 and 1.0, over the 0.5 bar (a reworded answer is flagged "Differs from the expected answer" and still passes).

**6. The same question as sales-dev**

- **Go to:** the **eng-dev window**, signed out and back in as `sales-dev`: left menu **Agents**, **platform-assistant**, **New chat**.
- **Type:** `Look up customer C-1001.`
- **See:** the agent cannot reach the records system; it may try other tools or ask a question first ([K2](K2-kagent-same-agent-different-user.md): that tool does not exist for sales-dev).
- Sign out and back in as `eng-dev` before the next module.

**7. Score it: fail**

- **Go to:** **admin window** (normal window, signed in as `admin`): left menu **Evaluations**.
- **Click:** **Create**, then **Run**.
- **Pick:** **Eval configuration**: `c1001-tools` (the eval set fills in)
- **Click:** **Conversations to grade**.
- **Click:** the checkbox on the newest `Look up customer C-1001.` row (the step 6 chat, no `Jordan Rivera`). Only this one.
- **Click:** **Start run**.
- **See:** Pass rate `0`, and **Compared to the previous run of this configuration**: both scores down.
- **See:** the reason in the case row: `Expected 1 call, made N. Missing: records_lookup_customer(customer_id=C-1001).`, plus `Not expected: ...` when it tried other tools, with expected and actual tool calls side by side.

**8. Open the trace behind the score**

- **Go to:** stay on the step 7 run, at the case row.
- **Click:** **View trace**.
- **See:** the sales-dev turn's trace: each model call, and an `execute_tool` span for any tool it tried instead of the records lookup (sometimes none). **Save as eval set** here does step 2 from any trace.

**9. The trend**

- **Go to:** **admin window** (normal window, signed in as `admin`): left menu **Evaluations**, **Overview** tab.
- **See:** pass rate by run, by grader, by agent and by model.
- **Point:** **Failing runs** can say 0 while a run scored 0%: the run's status **Succeeded** means grading ran, not that the agent passed. Read the pass rate.

## Expect

- Step 2: the set has 1 case and 1 turn, Source `Trace`.
- Step 5: Status `Succeeded`, Pass rate `100`, tool trajectory 1.00, response match about 0.6 to 1.0, depending on the wording.
- Step 7: Status `Succeeded`, Pass rate `0`, tool trajectory 0.00, response match about 0.1 to 0.2. What sales-dev tries instead changes from run to run (no tool, or `list_files`, `grep_file`, `bash`); the missing `records_lookup_customer` call does not.
- The runs list does not show which user made a chat; pick rows by their answer (`Jordan Rivera` or not) and their time.
- One run per conversation. A run over two conversations collapses into one row that shows the passing scores and hides the failure.

## Say

- The test is a real conversation, picked from tracing, not a hand-written script.
- Scoring reads the traces kagent already keeps in the cluster (ClickHouse). The agent is not rerun and not changed.
- Same difference as [K2](K2-kagent-same-agent-different-user.md), now as a score: the failure names the tool call that went missing and what the agent did instead.
- These graders are deterministic: an exact tool-call match and word overlap with the known-good answer (ROUGE-1). Each one has its own threshold.
- Built on the open source agentevals project. For a CI gate, or for agents outside kagent that emit OpenTelemetry traces, the agentevals CLI does the same scoring offline ([D3](D3-agentevals.md)).

## Don't claim

- CLI or CI gating from this page. Runs here are started in the UI; the pipeline gate is the offline CLI in [D3](D3-agentevals.md).
- Live scoring of every chat. A run scores the recorded conversations someone picks.
- LLM-judge graders. The lab has no judge model configured; only the deterministic graders are shown.
- That evaluations are generally available. Present it as experimental.
- What non-admin users see on the Evaluations page: untested. The lab shows it as `admin`, who sees every user's chats.
- Scoring gateway-only traffic (an app calling the gateway with no kagent agent). Gateway spans carry no message content, no `execute_tool` spans and no session key, so there is nothing to score them against.

## Cleanup

```bash
./scripts/clear-evals.sh
```
- Deletes every eval set, configuration and run, and the graded results; chats, traces and agents stay. The UI can delete sets and configurations but not runs.
- Safe mid-demo. `./reset.sh` runs it too.

<!-- nav:start -->
[All modules](README.md) · [Agents](README.md#agents) · Previous: [K9](K9-kagent-fleet-view.md) · Next: [L1](L1-llm-routing-failover.md)
<!-- nav:end -->
