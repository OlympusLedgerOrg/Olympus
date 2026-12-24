# tools

Local developer and agent tooling. None of it ships in the app or the server.
Each folder has its own README with setup and commands; run a tool's tests with
its `pnpm <name>:test` script (all of them run in `pnpm tooling:check`).

| Tool                          | What it does                                                                                      |
| ----------------------------- | ------------------------------------------------------------------------------------------------- |
| [agent-policy](agent-policy/) | The one rule for what work may go to the local model; every other tool here calls it              |
| [model-router](model-router/) | Recommends a cost-aware execution path for a task, by rules, without calling a model              |
| [prework](prework/)           | Orientation digest before a session's first change (`context` plus the router), one short summary |
| [qwen-local](qwen-local/)     | Asks the local model one question about given files, after the policy check                       |
| [serena](serena/)             | Project-scoped Serena MCP server for symbol navigation; disabled locally (see its README for why) |
| [verify-gate](verify-gate/)   | Runs the repo's own checks for whatever a change touched and stops at the first failure           |
| [wiserepo](wiserepo/)         | Local MCP server and CLI for repo Q&A, diff review and summaries against a local Ollama model     |
