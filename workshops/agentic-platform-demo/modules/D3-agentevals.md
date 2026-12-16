# D3 · agentevals CLI: score agent traces offline, as a pipeline gate

<!-- nav:start -->
[All modules](README.md) · [Ecosystem](README.md#ecosystem) · Previous: [D2](D2-agentshield.md)
<!-- nav:end -->

**Area:** Ecosystem · **Time:** 5 min

## Framing

- Agents change with every prompt, model and tool update, and nobody re-checks what they actually do.
- A regression should stop a release, not show up in front of users.
- Next: the open source agentevals CLI scores saved traces against a known-good run, and its exit code passes or fails a pipeline step.

**Proves:** An agent's recorded traces can be scored offline against a known-good run: did it call the expected tools, and is the answer close. A pass exits 0 and a fail exits 1, so any CI system can gate on it. No cluster, no rerun of the agent, no SDK.

**Needs:** The Mac only, not the lab. Install before the call (about 65 s; it pulls google-adk, litellm, scipy). Python 3.11 or later in a virtualenv (agentevals-cli 0.19.0 requires `>=3.11`; 3.12 tested), network to PyPI. No API keys for the deterministic metric shown here. For the same scoring in the product, in the kagent UI, use [K10](K10-kagent-evaluations.md).

## Steps

**1. Install the CLI**

- **Go to:** Terminal 1 (lab folder), on the Mac.
- **Run:**
```bash
python3.12 -m venv /tmp/agentevals-venv && . /tmp/agentevals-venv/bin/activate
pip install agentevals-cli==0.19.0
agentevals --version
```
- **See:** `agentevals, version 0.19.0`.

**2. A trace that matches the known-good run**

- **Go to:** stay in Terminal 1, in the sample folder.
- **Run:**
```bash
cd modules/files/d3-agentevals
agentevals run helm.json --eval-set eval_set_helm.json -m tool_trajectory_avg_score; echo "exit code $?"
```
- **See:** `[PASS]  tool_trajectory_avg_score  1  PASSED` and `exit code 0`. The trace called `helm_list_releases`, as the known-good run did.

**3. A trace that does not**

- **Go to:** stay in Terminal 1, in `modules/files/d3-agentevals`.
- **Run:**
```bash
agentevals run k8s.json --eval-set eval_set_helm.json -m tool_trajectory_avg_score; echo "exit code $?"   # fails on purpose
```
- **See:** `[FAIL] ... 0  FAILED`, `Expected: - helm_list_releases({})`, `Actual: (none)` and `exit code 1`. A pipeline step running this stops here.

**4. Machine-readable for CI**

- **Go to:** stay in Terminal 1, in `modules/files/d3-agentevals`.
- **Run:**
```bash
agentevals run helm.json --eval-set eval_set_helm.json -m tool_trajectory_avg_score --output json | python3 -m json.tool | head -30
cd ../../..
```
- **See:** score `1.0`, `PASSED`, and the expected and actual tool calls, for a CI report.

Editor: `modules/files/d3-agentevals/eval_set_helm.json` is the known-good run: the expected tool call per turn. The trace files are recorded OTLP JSON from a Kubernetes Helm agent.

**5, optional: the local web UI**

- **Go to:** Terminal 2, on the Mac, with the venv active (`. /tmp/agentevals-venv/bin/activate`).
- **Type:** `agentevals serve` (web UI on http://localhost:8001; Ctrl-C to stop).
- **Go to:** agentevals UI (http://localhost:8001). It does not open a browser by itself.
- **Click:** **Offline evaluations**.
- **Point:** from `modules/files/d3-agentevals`, drop `helm.json` into **Trace Files** and `eval_set_helm.json` into **Eval Set (Optional)**.
- **Click:** **Run Evaluation**.
- **See:** 100% pass rate, average score 1.000.

## Expect

- Step 2: `[PASS]  tool_trajectory_avg_score  1  PASSED`, exit code 0.
- Step 3: `[FAIL] ... 0  FAILED` with `Expected: - helm_list_releases({})` and `Actual: (none)`, exit code 1.
- Step 4: valid JSON with score 1.0, PASSED, and the expected and actual trajectories. `--output json` and `--output summary` keep the same exit codes.

## Say

- Same engine as the Evaluations page in kagent ([K10](K10-kagent-evaluations.md)): K10 is the in-product view, this is the pipeline gate on saved traces.
- It reads OTLP JSON or Jaeger JSON trace files, so traces exported from any OpenTelemetry backend can be scored after the fact.
- Deterministic metrics (tool trajectory, exact, in order or any order; response match), plus LLM judges and custom evaluators (a program that reads JSON on stdin and writes a score).
- `--emit-otel` sends the scores out as `gen_ai.evaluation.result` log events, parented to the evaluated spans, so they land next to the agent's traces.
- Apache 2.0, open source (`agentevals-dev`), under active development (v0.19.0, 2026-12-14).

## Don't claim

- That this card touches the lab. It scores bundled sample traces on the Mac; the lab's agents are scored in the product in [K10](K10-kagent-evaluations.md).
- Scoring gateway-only traffic. kagent agents' traces score through the built-in Evaluations page ([K10](K10-kagent-evaluations.md)). Traffic that only crosses agentgateway is not scorable today: gateway spans carry no message content, no `execute_tool` spans and no session key.
- That agentevals integrates with agentgateway or agentregistry.
- That the CLI is a supported product. It is open source in its own org, and its README warns "Expect breaking changes".
- LLM-judge metrics live: they need a judge model and key.
- Claude Code or other coding-agent scoring end to end: upstream calls that partial.

## Cleanup

```bash
deactivate 2>/dev/null || true   # leave the venv if this shell is in it
rm -rf /tmp/agentevals-venv
```
- Stop `agentevals serve` with Ctrl-C first, if step 5 ran. Nothing in the cluster was touched.

<!-- nav:start -->
[All modules](README.md) · [Ecosystem](README.md#ecosystem) · Previous: [D2](D2-agentshield.md)
<!-- nav:end -->
