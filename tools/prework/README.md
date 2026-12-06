# prework

Automatic orientation before a session's first change: runs three of the four
no-model commands from `AGENTS.md`'s "First job on this repo" — `context`,
`circuits` and `route.mjs` — and returns one short digest instead of the 5.6 KB
of JSON `context` prints. The fourth, `verify-gate --dry-run`, plans checks for
a diff that does not exist before the work starts, so it stays manual.

| command                                                    | what the digest keeps                                                                                                                                  |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `node tools/wiserepo/bin/wiserepo.mjs context`             | project + version, pinned constants (`LAZY_DEPTH`, `CANOPY_RECOMPUTE_CAP`, node/leaf prefixes), how many constants and leaf-hash implementations exist |
| `node tools/wiserepo/bin/wiserepo.mjs circuits`            | how many ZK circuits are ready and which are still placeholders (the setup command is `null`: the ceremony is retired, ADR-0045)                                    |
| `node tools/model-router/route.mjs "<task>" [--paths ...]` | the tier, agent and model the impending work belongs to, and why the local model is or is not allowed                                                  |

None of the three calls a model and nothing leaves the machine. A run takes
about 1.1 s warm — 0.5 s per wiserepo command, 0.1 s for the router, the rest
Node startup — and 3–4 s on a cold first run. It runs once per session, before
the first edit.

## Why a hook

`AGENTS.md` asks an agent to run those commands by hand at the start of a
session. Nothing enforced it, so in practice a session can start editing without
knowing whether the circuit artifacts are real, or which tier its task belongs
to. The three checks are instant, so being wrong about them costs more than
always asking.

## When it fires

- The first edit of a session, under either host's names: `Edit` / `MultiEdit` /
  `Write` / `NotebookEdit`, or `str_replace` / `write_file` / `apply_patch`.
- The first shell command matching `cargo`, `pnpm`, `npm`, `node tools/…`,
  `bash scripts/…` or `git commit`, including behind a `cd … &&` or an
  `API_KEY=…` prefix.
- Once per session: the mark is keyed on the host's `session_id` for 12 hours.
  A host that sends no payload gets a 30-minute window instead, so an ordinary
  `Read`/`Grep`-only session never triggers it and a manual run cannot spam.

Output is a digest; the full stdout of all three commands is written to
`.olympus-logs/prework/runs/<session>-<timestamp>.log`, with the session marks
in `.olympus-logs/prework/state/`. Both are gitignored and pruned after 14 days.
The router also appends its normal decision line to
`.olympus-logs/route-report.jsonl`, with a `pre-work:` task prefix so those
entries are separable from hand-run ones.

## Safety

The hook always exits `0`. A missing `node_modules`, a malformed payload or a
tool that throws must never block an edit; the digest says which command did not
answer (`skipped: context: …`) and the work continues. There is no path where
_prework itself_ modifies a tracked file. One inherited setting can still write
one: the router appends its decision line to `OLYMPUS_ROUTE_LOG_PATH` when that
variable is set (see [`tools/agent-policy/log.mjs`](../agent-policy/log.mjs)),
and a value pointing inside the checkout — `package.json`, say — is a tracked
file. Leave it unset to keep the log in the gitignored
`.olympus-logs/route-report.jsonl`.

## Registering it

- **Claude Code** — committed in `.claude/settings.json` as a `PreToolUse` hook
  matching `Edit|MultiEdit|Write|NotebookEdit|Bash`, calling the script with
  `--stdin --claude-json` so the digest reaches the model through
  `hookSpecificOutput.additionalContext`. stdin is read only when `--stdin` is
  passed, so a manual run in a terminal cannot block on an open pipe. The
  matcher is broad because Claude Code's `if` field takes one permission rule
  per handler, so host-side filtering would need an entry per command family
  (`cargo`, `pnpm`, …) and would still miss the ones nobody listed. The script
  holds that filter in one place and also works on hosts without `if`; the cost
  is a Node start (~0.15 s) on every Bash call, which exits with no output for
  anything that is not a build.
- **Codex / Freebuff** — neither reads this repo's `.claude/settings.json`, and
  both keep hook configuration per user (their MCP registration is per-user for
  the same reason; see `tools/wiserepo/README.md`), so there is nothing to commit
  here. In Freebuff, add it under Settings → Hooks. The script understands both
  hosts' tool names (`Edit`/`MultiEdit`/`Write`/`NotebookEdit` and
  `str_replace`/`write_file`/`apply_patch`, plus `Bash` and
  `run_terminal_command`), so the matcher can name whichever the host offers.

  A hook registered at user level outlives a branch switch, so pointing it at
  `tools/prework/prework.mjs` directly fails on any branch that does not carry
  this tool yet. Register the shim instead: copy [`shim.mjs`](shim.mjs) to a
  permanent path (for example `~/.agents/olympus-prework.mjs`), set
  `PREWORK_ROOT` or the default path inside it to this checkout, and point the
  host at `node "<that path>"`. It exits 0 when the script is absent, pins `cwd`
  to the checkout, and forwards a payload when the host sends one. It forwards
  extra arguments too (so `--claude-json` can be pinned in the hook command),
  and picks the reply format itself: Claude Code's payload carries
  `hook_event_name`, so the shim asks for the `hookSpecificOutput` envelope for
  it and plain text for every other host. `PREWORK_CLAUDE_JSON=1`/`=0` overrides
  that guess when a host changes shape.

  `tools/prework/prework.mjs` anchors itself to its own checkout too, so a
  manual run from a subdirectory still reads the right tree.

  Without a payload it orients at most once per 30 minutes, so it cannot become
  a per-call cost. The hook has run under Freebuff Desktop — it executed and
  logged there — but that host decides whether to show the digest to the model;
  the `additionalContext` envelope is Claude Code's documented route.

## Knobs

| Variable / flag            | Meaning                                                    |
| -------------------------- | ---------------------------------------------------------- |
| `PREWORK_DISABLE=1`        | skip the hook entirely (any value except `0`)              |
| `--force`                  | ignore the once-per-session mark                           |
| `--claude-json`            | emit `{"hookSpecificOutput": …}` instead of plain text     |
| `PREWORK_CLAUDE_JSON=1`    | shim only: force the hook envelope (or `=0` for plain text) |
| `--stdin`                  | read the hook payload (one JSON object) from stdin         |
| `--task "…"` `--paths a,b` | manual run with an explicit task instead of a hook payload |

## Tests

```bash
node --test tools/prework/prework.test.mjs
```

The tests inject the command runner, so they assert the exact argv sent to
`wiserepo` and the router, the once-per-session claim, the fail-open path and
both hosts' tool names and payload shapes, without spawning a process or
needing Ollama.
