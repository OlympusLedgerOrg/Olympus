# Local model router

Recommend a cost-aware execution path, deterministically and without consulting a model:

```powershell
node tools/model-router/route.mjs "trace callers of the authentication middleware"
node tools/model-router/route.mjs "summarize docs/architecture.md" --paths docs/architecture.md
```

Routing is decided by rules, not by a model. `tools/agent-policy` owns the
decision — whether the local model may see the task's paths, and which tier the
task class belongs to — and this script owns the vocabulary (which task class the
prose describes) and the mapping from tier to the model names the existing
consumers already read. Hard-coded repository rules send cryptography,
authentication, authorization, proofs, SMT, migrations, ledger, secrets and
security work to Codex with high reasoning, and name Claude as an independent
reviewer; an allowlisted docs-style question stays on the local model; ordinary
implementation work lands on the mid tier.

`--probe-local` additionally reports whether an Ollama daemon answers, as
`"ollama": "up" | "unavailable" | "http-<status>"`, from a `GET /api/tags` with a
1.5 s timeout. It never changes the decision: a router whose answer depends on
whether a daemon happens to be running cannot be reproduced or reviewed. (This
file previously said the router "asks local Ollama when available" and "falls
back to those rules" when it is not — routing has never consulted a model. An
agent that cannot reach a model still gets a correct tier from the rules.)

A successful run appends one line to `.olympus-logs/route-report.jsonl`
(gitignored) and prints the decision as JSON on stdout; the usage-error path
exits before either. Exit codes: `0` routed, `1` usage error or an unusable task
description. `routeTask()` can also be imported by another tool.

This prints a recommendation only. It does not authenticate providers, select a
paid model, or spend subscription/API credits.
