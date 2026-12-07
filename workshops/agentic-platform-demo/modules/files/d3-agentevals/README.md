# D3 sample traces

Copied from [agentevals-dev/agentevals](https://github.com/agentevals-dev/agentevals) `samples/` at commit bce92f8 (2026-12-07), Apache License 2.0.

- `helm.json`: recorded OTLP JSON trace from a Kubernetes Helm agent that calls `helm_list_releases` (PASS)
- `k8s.json`: a trace that does not call it (FAIL)
- `eval_set_helm.json`: the golden run, the expected tool call per turn
