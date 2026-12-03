# 09 · Bring your own agent (Deep Agents)

Run an agent built with LangChain Deep Agents (a LangGraph-based framework) on Agent Substrate with kagent's BYO harness, and measure how long it takes to wake for each turn.

**Type:** Do · **Time:** 90 min · **Proves:** A BYO agent on Substrate; wake time measured

## Goal

- Package a Deep Agents graph in an image that meets kagent's BYO contract.
- Run it as an Agent: `Harness` with `spec.byo`, an `AgentTemplate`, an `Agent`.
- Its model calls go through agentgateway as the signed-in user (lab 08), with no secret in the image or the Harness.
- Measure the time each turn costs because kagent suspends the agent between turns, and record it against a target.

## Before you start

- Lab 08 done: `via-gateway` ModelConfig, token propagation on, gateway accepts kagent tokens, `gw-assistant` Ready.
- `docker` (or another OCI builder), `uv`, and push access to a registry the cluster can pull from.
- The kagent Python workspace that matches your controller (`2026.11.2`): the folder with `packages/`, `samples/` and `uv.lock`. Ask Solo which source and tag to use; the samples here come from that workspace.
- What this lab ships: [`manifests/09-deep-agent/`](../manifests/09-deep-agent/) (image source), [`09-20-byo-deep-agent.yaml`](../manifests/09-20-byo-deep-agent.yaml), [`09-30-measure-wake.sh`](../manifests/09-30-measure-wake.sh).
- _Unverified:_ Solo has not built or run a Deep Agents image on kagent. The image source follows the LangGraph sample that ships with kagent; treat the Deep Agents parts as yours to prove in this lab.
- `source env.sh`. This lab uses `GATEWAY_NS`, `GATEWAY_NAME`, `GW_URL`, `GW_INTERNAL_URL` and `KAGENT_RELEASE` from it, and `KAGENT_DEV_TOKEN` from lab 08 in your shell.
- New variables in this lab:

```bash
export KAGENT_PY_SRC="$HOME/src/kagent/python"            # kagent Python workspace for 2026.11.2
export BYO_REPO="registry.example.internal/agents/deep-research"
export BYO_IMAGE=""                                        # set in step 3: ${BYO_REPO}@sha256:<digest>
export WORKER_POOL=""                                      # set in step 1
export SNAPSHOT_LOCATION=""                                # set in step 1
export WAKE_TARGET_P50_S="2.0"                             # agree these before you measure
export WAKE_TARGET_P95_S="4.0"
```

## Steps

**1. Reuse the default Harness's Substrate settings**

- **Run:**

```bash
export WORKER_POOL="$(kubectl --context "$KCTX" -n "$KAGENT_NS" get harness kagent-default -o jsonpath='{.spec.substrate.workerPoolRef.name}')"
export SNAPSHOT_LOCATION="$(kubectl --context "$KCTX" -n "$KAGENT_NS" get harness kagent-default -o jsonpath='{.spec.substrate.snapshotPolicy.location}')"
echo "$WORKER_POOL $SNAPSHOT_LOCATION"
```

- **See:** A WorkerPool name and a snapshot location such as `s3://...`.
- Every Harness needs both. The BYO agent shares the pool with your other agents.

**2. Add the Deep Agents sample to the kagent Python workspace**

- **Run:**

```bash
cp -R manifests/09-deep-agent "$KAGENT_PY_SRC/samples/langgraph/deep-research"
diff "$KAGENT_PY_SRC/samples/langgraph/currency/currency/cli.py" \
     "$KAGENT_PY_SRC/samples/langgraph/deep-research/deep_research/cli.py" || true
(cd "$KAGENT_PY_SRC" && uv lock && grep -A2 '^name = "deepagents"' uv.lock)
```

- **See:**
  - The diff against the LangGraph sample: same bootstrap, same `KAgentApp`, plus a startup timing line.
  - The `deepagents` version that `uv.lock` pinned. Record it.
- What changes from the LangGraph sample:
  - `create_deep_agent` replaces `create_react_agent`. It returns a compiled LangGraph graph, so `KAgentApp(graph=...)` serves it unchanged.
  - The graph adds planning (`write_todos`), a virtual file system in graph state, and subagents (`task`).
  - The model is `ChatOpenAI` pointed at the gateway: `OPENAI_BASE_URL`, `MODEL_NAME` and a placeholder `OPENAI_API_KEY` come from the Harness.
  - The checkpointer writes to `/data`, the only directory kept between turns. Deep Agents' todos and files live in graph state, so they persist with it.
- Check `create_deep_agent`'s signature for the pinned version: older releases take `instructions=`, newer take `system_prompt=`.

**3. Build, push, pin by digest**

- **Run:**

```bash
(cd "$KAGENT_PY_SRC" && docker build . -f samples/langgraph/deep-research/Dockerfile -t "${BYO_REPO}:poc" && docker push "${BYO_REPO}:poc")
export BYO_IMAGE="$(docker inspect --format '{{index .RepoDigests 0}}' "${BYO_REPO}:poc")"
echo "$BYO_IMAGE"; docker image ls "${BYO_REPO}:poc" --format '{{.Size}}'
```

- **See:**
  - `BYO_IMAGE` ends in `@sha256:` and 64 hex characters. A tag alone is rejected by the Harness schema.
  - The image size. Record it; size is one of the wake-time levers.
- Keep the bookworm base and the uv-managed Python from the sample. The sample notes that gVisor checkpoint and restore crash processes built on newer glibc.

**4. Create the BYO agent**

- **Run:**

```bash
envsubst < manifests/09-20-byo-deep-agent.yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" -n "$KAGENT_NS" wait agent/deep-research --for=condition=Ready --timeout=600s
kubectl --context "$KCTX" -n "$KAGENT_NS" get agent deep-research \
  -o jsonpath='{.status.workloadImage}{"\n"}{range .status.conditions[*]}{.type}={.status} {.reason}{"\n"}{end}'
```

- **See:**
  - `Ready=True`, `Compatible=True`, `ResolvedRefs=True`.
  - `workloadImage` equals `BYO_IMAGE`.
- The Harness has `spec.byo: {}`, the pinned image, the required `command`, and literal `env` values only.
- No Secret anywhere: the AgentTemplate references `via-gateway`, so kagent allows the gateway origin and the egress gateway swaps the user's token for the placeholder.
- `Ready` comes from `/readyz` on 8081. It does not prove A2A on port 80 works; step 5 does.

**5. Talk to it**

- **Run:** (Terminal 2: `kubectl --context "$KCTX" -n "$KAGENT_NS" port-forward svc/${KAGENT_RELEASE}-controller 8083:8083`)

```bash
a2a_send() {  # a2a_send <token> <agent> <text> [contextId]; prints state, contextId, reply
  curl -sS -X POST "http://localhost:8083/agents/${KAGENT_NS}/$2" \
    -H "Authorization: Bearer $1" -H 'A2A-Version: 1.0' -H 'Content-Type: application/json' \
    -d "$(jq -n --arg t "$3" --arg id "$(uuidgen)" --arg ctx "${4:-}" \
      '{jsonrpc:"2.0",id:"1",method:"SendMessage",params:{message:({messageId:$id,role:"ROLE_USER",parts:[{text:$t}]}
        + (if $ctx == "" then {} else {contextId:$ctx} end))}}')" \
  | jq -r '.result.task | .status.state, .contextId, (.artifacts[-1].parts[0].text // .status.message.parts[0].text // "")'
}
a2a_send "$KAGENT_DEV_TOKEN" deep-research "Plan three steps to compare two caching strategies, write the plan to plan.md, then summarise it in two lines."
```

- **See:** `TASK_STATE_COMPLETED`, a Session ID, and a two-line summary.
- **Run:**

```bash
export CTX="<contextId from above>"
a2a_send "$KAGENT_DEV_TOKEN" deep-research "What is in plan.md? Quote the first step." "$CTX"
kubectl --context "$KCTX" -n "$GATEWAY_NS" logs "deploy/${GATEWAY_NAME}" --since=5m \
  | grep 'protocol=llm' | grep -oE 'user="[^"]*"|http.status=[0-9]+' | paste - - | tail -3
```

- **See:**
  - The first step from `plan.md`. The file came back from the checkpoint in `/data` after the suspend.
  - Model calls with `user="<dev user>"`. The BYO agent reached the model through the gateway, as the user.

**6. Measure the wake time**

- **Run:**

```bash
chmod +x manifests/09-30-measure-wake.sh
manifests/09-30-measure-wake.sh deep-research 20 600
manifests/09-30-measure-wake.sh gw-assistant 20 600
```

- **See:**
  - For each agent, `p50` and `p95` per case: `new`, `follow`, `idle`, `model`.
  - A `restore` line from Agent Substrate's own records, if its Actor events go to stdout.
- The run takes about 40 minutes per agent with the defaults (three idle samples of 10 minutes). Lower `600` for a first pass.
- How to read it:
  - `model` is the same prompt straight to the gateway. It is the floor.
  - `follow` minus `model` is what one turn costs beyond the model: resume, process start, imports, graph build.
  - `new` adds Session creation. `idle` shows whether a long gap changes anything.
  - `gw-assistant` is the Go `kagent` runtime on the same pool: the reference for "how fast can it be here".

**7. Record the numbers**

- **Run:**

```bash
for a in deep-research gw-assistant; do echo "== $a"; cat "wake-$a.csv" | head -3; done
echo "targets: p50 ${WAKE_TARGET_P50_S}s  p95 ${WAKE_TARGET_P95_S}s (turn time minus model time)"
kubectl --context "$KCTX" -n "$KAGENT_NS" get pods -l "ate.dev/worker-pool=${WORKER_POOL}" -o wide
```

- **See:** The raw CSVs to attach to the POC tracker, and the Worker nodes they ran on.
- Copy this table into the tracker:

| Agent | Image size | new p50 / p95 | follow p50 / p95 | idle p50 / p95 | model p50 | follow minus model p50 | Target met |
|---|---|---|---|---|---|---|---|
| deep-research (Python, Deep Agents) | | | | | | | |
| gw-assistant (Go kagent runtime) | | | | | | | |

**8. Try one lever and measure again**

- **Run:**

```bash
kubectl --context "$KCTX" -n "$KAGENT_NS" patch harness deep-research --type merge \
  -p '{"spec":{"workload":{"command":["uv","run","--no-sync","samples/langgraph/deep-research/deep_research/cli.py"]}}}'
kubectl --context "$KCTX" -n "$KAGENT_NS" wait agent/deep-research --for=condition=Ready --timeout=600s
manifests/09-30-measure-wake.sh deep-research 20 0
```

- **See:** `follow` numbers with the sample's `uv run` style start instead of the venv's Python. Compare with step 6.
- Put the command back (re-apply `09-20-byo-deep-agent.yaml`) and keep the faster one.
- Each lever is one change and one re-measure. Record each row.

## Check

- `deep-research` is `Ready`, answers over A2A, and keeps its files across turns (steps 4 and 5).
- Its model calls appear in the gateway log under the user's identity (step 5).
- Wake numbers for `deep-research` and `gw-assistant` are recorded with p50 and p95, against the agreed target (steps 6 and 7).

## Roll back

- **Run:**

```bash
envsubst < manifests/09-20-byo-deep-agent.yaml | kubectl --context "$KCTX" delete --ignore-not-found -f -
rm -f wake-deep-research.csv wake-gw-assistant.csv
```

- **See:** The Agent, AgentTemplate and Harness gone. Sessions of the deleted Agent no longer resolve.
- The image stays in your registry; delete it there if needed.

## Notes

- **The BYO contract.** The image serves A2A over gRPC (`lf.a2a.v1.A2AService`) on port 80, and `GET /readyz` on 8081 within 30 seconds. The address is fixed; JSON-RPC-only images are never reached.
- **A wrong port still looks Ready.** The invoke then fails with `Connect: tunnel failed`. Read `runtime.port` from `/config/config.json`, or bind 80.
- **The helper does the bootstrap.** `materialize_from_bootstrap("/config")` fetches the revision bundle and writes `/config/config.json` and `/config/agent-card.json`. Use the helpers from the same kagent release as the controller.
- **Docs and code disagree on the LangGraph helper.** The BYO page says `kagent-langgraph` serves JSON-RPC only. The `2026.11.2` source serves gRPC on `[::]:80` and `/readyz` on 8081. If your helper version differs, check before building.
- **Env is literal only.** `spec.env` takes `value` strings. Credentials go on a ModelConfig, RemoteMCPServer or EgressPolicy, where the egress gateway injects them.
- **Trust the egress CA.** HTTPS from the sandbox is intercepted. Actors get CA variables and `SSL_CERT_DIR`; custom HTTP clients must honor them.
- **Per-turn suspend, `Data` scope.** kagent suspends the Actor at every turn boundary and snapshots only `/data`. Process memory is not kept. Each resume starts new containers from the image, so each turn pays container start, interpreter start, imports and graph build.
- **The docs disagree on memory.** The BYO page says the whole Actor is snapshotted and in-memory state survives. The suspend-and-resume page says kagent sets `Data` scope. Design for `Data`: keep state in `/data`. Step 5 tests it.
- **Memory snapshots are not exposed.** Agent Substrate has a `Full` scope that keeps process memory; kagent does not offer it. Do not plan on it.
- **Levers that exist today:**
  - a smaller image: one workspace package (`uv sync --package`), no build tools in the final stage;
  - fewer imports at startup: import heavy libraries inside the tools that use them (lazy imports);
  - bytecode compiled at build time (the Dockerfile does this);
  - start the venv's Python directly rather than through `uv run`;
  - the Go runtime: the docs recommend the Go helper for smaller images and faster startup.
- **No published wake numbers.** Solo does not publish activation figures. Your numbers from step 6 are the baseline.
- **BYO limits.** No long-term memory, structured output is rejected, and the Python helper does not load AgentTemplate skills. The BYO agent card lists no skills and no human-in-the-loop extension.
- **Tools for a BYO agent** are the image's job. _Unverified:_ calling the governed MCP endpoint from the image with the user's token.

## References

- [Bring your own agent](https://docs.solo.io/kagent/latest/agents/bring-your-own-agent/)
- [Run your own agent image](https://docs.solo.io/kagent/latest/examples/a2a-byo/)
- [Agent harness](https://docs.solo.io/kagent/latest/agents/agent-harness/)
- [Suspend and resume](https://docs.solo.io/kagent/latest/about/substrate-runtime/suspend-and-resume/)
- [Agent Substrate telemetry](https://docs.solo.io/kagent/latest/observability/substrate-telemetry/)
- [Tune Agent Substrate](https://docs.solo.io/kagent/latest/operations/tune-agent-substrate/)
- [Token propagation](https://docs.solo.io/kagent/latest/security/token-propagation/)
- [Call an agent over A2A](https://docs.solo.io/kagent/latest/examples/a2a-agents/)
- LangChain Deep Agents documentation (docs.langchain.com)
