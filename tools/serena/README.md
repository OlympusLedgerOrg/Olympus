# serena

Project-scoped [Serena](https://github.com/oraios/serena) MCP server: LSP-backed
symbol navigation and symbol-scoped edits. `.mcp.json` registers it and
`AGENTS.md` says when to reach for it; this file owns the setup. It is
**disabled locally** — its 23 tool schemas cost 6,669 tokens on every request
(9,862 pretty-printed; measured below), and `code_search` / `rg` answer symbol
location for free — through
`disabledMcpjsonServers` in `.claude/settings.local.json` (local, gitignored;
never the committed `.mcp.json`). Codex does not read `.mcp.json` — its
registration snippet lives in `tools/wiserepo/README.md` and is the same shape
for both servers.

## What it costs, and when it earns it

Measured 2026-12-04 against Serena 2.1.0 in this checkout: the MCP `tools/list`
captured from the running server, tokenised with `cl100k_base` (the `o200k`
count is within 3%).

| Interface                                          | Tools | Compact JSON | Pretty JSON |
| -------------------------------------------------- | ----- | ------------ | ----------- |
| `--agent-interface tools` (the launcher's default) | 23    | 6,669        | 9,862       |
| `--agent-interface repl`                           | 2     | 1,052        | 1,231       |

The ~7.7k still quoted in `AGENTS.md` sits between those two serialisations of
the same 23 schemas; the difference is tokenizer and formatting, not content.
For scale, the median file under `src-tauri/src` is 3,319 tokens (165 files, p90
10,460) and wiserepo's two-tool subset is 228, so **the full interface costs
about two typical (median) Rust files — on every request**.

**Break-even rule.** The schema is paid per request; the saving is collected per
call. Serena earns its place when it removes, on average per request, at least
two typical files of reading — in practice when the work is symbol-level and
repeated:

- renames and symbol-scoped edits, which change a function without reading its
  file (`rename_symbol`, `replace_symbol_body`);
- "who calls this" over a widely used function, where `rg` also returns comments,
  strings and same-named items from other crates (`find_referencing_symbols`);
- orientation in a large unfamiliar file (`get_symbols_overview`).

It loses on one-off "where is X" lookups (`code_search` / `rg` are free), on
non-code files (Markdown, YAML, SQL, generated JSON — no symbols to find), and on
security or crypto verdicts, which read the source regardless.

### The REPL interface, measured

`--agent-interface repl` replaces the 23 schemas with `serena_repl` (947 tokens)
plus `initial_instructions` (103), and runs the same engine behind a Python REPL.
Set `SERENA_AGENT_INTERFACE=repl` in the server's environment to launch it
through the launcher; the default stays `tools`.
A real cross-file rename driven through it here — `configured_threshold` to
`default_quorum_threshold`, touching `src-tauri/src/quorum/mod.rs` and
`src-tauri/src/api/credentials/quorum.rs` — went like this:

- `initial_instructions` returns the manual (7,564 chars, ≈1,900 tokens) **and
  the session id every `serena_repl` call must pass as `session`**. Cold
  rust-analyzer: 76 s; warm: 15 s. A session pays that once.
- The manual's examples call bare `lsp.find_symbol`; the real namespace is one
  entrypoint object `s` — `s.lsp.*`, `s.edit.*`, `s.fs.*`. The wrappers expose
  only `(*args, **kwargs)`, so argument names come from the tools-mode schema
  (`name_path`, `relative_path`, `new_name`).
- `s.lsp.find_referencing_symbols(name_path=..., relative_path=...)` returned
  both references in 653 chars (≈180 tokens); the first call took 38 s while the
  language server answered.
- `s.lsp.rename_symbol(name_path=..., relative_path=..., new_name=...)` applied
  both references plus the definition in 469 ms and returned a 93-character
  confirmation. `cargo check -p olympus-desktop --tests` confirms it compiles.

So the REPL is ~1.1k tokens of schema instead of ~6.7k, in exchange for writing
calls as Python, reading one manual per session, and threading a session id. In a
long refactor session that is a clear win; for a single edit the manual costs
more than the schema saves, and the 23-tool interface stays the default here.

## Install into its own venv

Do **not** install it into the shared user site-packages. `serena-agent` 2.1.0
pins `mcp==2.2.0` and `click==8.3.1`, while the semgrep 1.168.0 installed there
pins `mcp==1.23.3` and `click~=8.1.8`. A `pip install --user serena-agent`
upgrades those two and leaves semgrep's dependency view broken — that is not
hypothetical, it happened while wiring this up and had to be reverted.

Windows (Git Bash):

```bash
python -m venv "$LOCALAPPDATA/serena-venv"
"$LOCALAPPDATA/serena-venv/Scripts/python.exe" -m pip install "serena-agent==2.1.0"
setx SERENA_BIN "$LOCALAPPDATA\\serena-venv\\Scripts\\serena.exe"
```

The version is pinned to the one CI tests (`SERENA_VERSION` in
`.github/workflows/ci.yml`); a version bump moves both together, because the
suite asserts the MCP surface of the release it runs.

POSIX: the same venv with `bin/serena` instead of `Scripts/serena.exe`, and
export `SERENA_BIN` from your shell profile. `serena init` is optional: the
global `~/.serena/serena_config.yml` is reused when present, and a missing
project config is auto-generated on first start (`Saving project configuration
to <repo>\.serena\project.yml`). `.serena/` is gitignored here.

## Knobs

| Variable                   | Default          | Meaning                                                                                                 |
| -------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------- |
| `SERENA_BIN`               | `serena` on PATH | the Serena executable the launcher spawns                                                               |
| `SERENA_AGENT_INTERFACE`   | `tools`          | `tools` (one tool per operation) or `repl` (~1.1k schema tokens); any other value fails the launcher    |
| `SERENA_NODE`              | `node`           | interpreter for the launcher; set it when a client's PATH lacks node (same as `WISEREPO_NODE`)          |
| `SERENA_PROJECT_ROOT`      | this checkout    | overrides the pinned cwd; a relative value resolves against the caller's cwd                            |
| `SERENA_REQUIRE_HANDSHAKE` | unset            | when set (any value but `0`/`false`), a run without `SERENA_BIN` fails instead of skipping; CI sets `1` |
| `SERENA_USAGE_REPORTING`   | unset (on)       | `false` disables the startup usage ping; `.mcp.json` sets it for this project                           |

## Network behavior

Serena is local for code intelligence: indexing, symbol search and diagnostics
run on this machine, and no source, file names, prompts or tool results are
uploaded to Serena's authors or a model. The MCP client is separate; a cloud
client may send tool results to its own model.

Serena's own runtime requests are limited to:

- a startup usage ping to `https://oraios-software.de/serena_usage.php` (OS,
  version, language backend, context, agent interface and dashboard flag; no
  project path or source) — `.mcp.json` sets `SERENA_USAGE_REPORTING=false`, so
  this project skips it. Clients that do not read `.mcp.json` need the same
  variable in their own server environment;
- when the dashboard is enabled, a startup news fetch and PyPI version check;
  opening the dashboard page also loads Google Fonts, jsDelivr and banner
  metadata. The dashboard listens on 127.0.0.1, and these requests carry no
  source. The global `web_dashboard` setting is left alone; and
- first-use downloads of missing language-server dependencies (pinned and
  integrity-checked where Serena manages the download). They are downloads, not
  uploads. The language server and cargo are separate programs and may have their
  own network behavior.

## Freebuff

Neither Freebuff surface reads `.mcp.json`, and Desktop does not read a
repository's `.agents/mcp.json` either: its orchestrator loads servers from
`~/.agents/mcp.json` only (`agentsConfigPath` in `McpConfigStore`), with
approvals and enable flags in `~/.freebuff/mcp.json`. Register the entry at that
path — Settings → MCP / Connectors → _Add server_ — and approve it; a hand-added
entry loads disabled until you do. The CLI is the surface that reads the project
file. `tools/wiserepo/README.md` owns the snippet and the per-host detail.

## Why the launcher pins the cwd

`.mcp.json` runs `tools/serena/bin/mcp-launcher.mjs`, which starts
`serena start-mcp-server --context ide --project-from-cwd` with its working
directory pinned to this checkout.

Both flags depend on that. Serena resolves its project from the process's cwd
(`--project-from-cwd` walks up to the nearest `.git`), and an MCP client spawns
`command` in **its own** directory — for a GUI/IDE client, frequently not this
repo. Launched that way Serena starts with no project activated (its log reads
`No project root found from cwd=…`) and every symbol tool fails until someone
calls `activate_project`. `--context ide` is Serena's single-project context, so
the project is fixed at startup rather than switched mid-session.

The launcher also sets `--agent-interface` to `tools` by default. That setting
lives in
`~/.serena/serena_config.yml`; a fresh config (a CI runner's clean home) selects
the REPL interface, which exposes `serena_repl` instead of one tool per
operation, so `find_symbol` and the rest disappear while the server still starts.
This repository wants the per-operation tools, so the launcher asks for them
explicitly rather than inheriting whatever the machine configured.
`SERENA_AGENT_INTERFACE=repl` opts into the REPL interface deliberately (see
"The REPL interface, measured" below); any other value fails the launcher with
a message naming the two it accepts, rather than silently falling back to the
machine's setting.

The web dashboard follows `~/.serena/serena_config.yml`, which has
`web_dashboard: true` and `web_dashboard_open_on_launch: false`: it listens on
127.0.0.1 and opens no browser.

## The scout profile (`.mcp.scout.json`)

`.mcp.scout.json` registers Serena and wiserepo for a read-only scout.
Launch it with the strict MCP config so only those registrations load.

```bash
claude --strict-mcp-config --mcp-config ./.mcp.scout.json --tools ""
```

`--strict-mcp-config` ignores every other registration — the project's
`.mcp.json`, user config, plugins — and `--tools ""` removes the client's own
file, search, shell and edit tools. That last part is what stops code being read
outside the servers' menus, so the scout's reach is this file plus the tool lists
behind it, and nothing else.

Serena's entry points at `bin/mcp-launcher.mjs`, so the cwd pinning,
`--project-from-cwd` and `--agent-interface tools` described above all apply.
That means `SERENA_BIN` has to be set as in **Install into its own venv**; if it
is unset and `serena` is not on PATH, the server fails to start with a message
naming both — the client reports a failed server, which is the intended outcome,
not a silent fallback to the unconfigured menu (measured: 25 tools, editing
included).

The `wiserepo` entry mirrors `.mcp.json` — the same launcher, model and
two-tool subset (`olympus_context,repo_qa`) — so the scout can ask questions
about this repo from its own local index, in one place that cannot drift from
the project registration. It needs `ollama serve` running; see
`tools/wiserepo/README.md`.

## The ignored-path boundary

`ignored_paths` is not hand-maintained. `tools/agent-policy/crypto-paths.json`
is the single list, and `tools/serena/bin/sync-ignores.mjs` writes it here:

- the hand-written `paths` entries, and
- every file inside a `closedRoots` directory that is not on that directory's
  `allow` list. `app/public-ui/src/lib` is a closed set, so a new crypto helper
  there is ignored because it is new — not because its name matched a marker.

`pnpm serena:ignores:check` exits 1 when this file is stale, and it runs inside
`pnpm tooling:check`. A CI checkout has no `.serena/` (the directory is
machine-local and gitignored), so the test suite keeps a committed stand-in,
`tools/serena/test/fixtures/project.yml`, regenerated with
`--project tools/serena/test/fixtures/project.yml`, and proves the writer
against the real list from the repository instead.

## Tests

```bash
pnpm serena:test         # launcher and scout profile tests
pnpm serena:ignores:test  # node --test tools/serena/test/sync-ignores.test.mjs
pnpm serena:ignores:check # is .serena/project.yml ignored_paths current?
```

Wired into `pnpm tooling:check` and the verify gate's `tools/<name>/` row. The
argv, root-resolution and missing-binary tests always run. The live handshake
test skips unless `SERENA_BIN` points at an installed Serena, so locally it
runs only for a developer who has one. CI does not skip it: the
`serena-handshake` job in `.github/workflows/ci.yml` installs `serena-agent`
into a throwaway venv, exports `SERENA_BIN`, sets `SERENA_REQUIRE_HANDSHAKE=1`,
and runs this suite — so a job whose install went missing fails instead of
reporting green with the handshake silently skipped.
