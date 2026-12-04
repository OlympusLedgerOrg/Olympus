# serena

Project-scoped [Serena](https://github.com/oraios/serena) MCP server: LSP-backed
symbol navigation and symbol-scoped edits. `.mcp.json` registers it and
`AGENTS.md` says when to reach for it; this file owns the setup. It is
**disabled locally** — its 23 tool schemas cost ~7.7k tokens on every request,
and `code_search` / `rg` answer symbol location for free — through
`disabledMcpjsonServers` in `.claude/settings.local.json` (local, gitignored;
never the committed `.mcp.json`). Codex does not read `.mcp.json` — its
registration snippet lives in `tools/wiserepo/README.md` and is the same shape
for both servers.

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
| `SERENA_NODE`              | `node`           | interpreter for the launcher; set it when a client's PATH lacks node (same as `WISEREPO_NODE`)          |
| `SERENA_PROJECT_ROOT`      | this checkout    | overrides the pinned cwd; a relative value resolves against the caller's cwd                            |
| `SERENA_REQUIRE_HANDSHAKE` | unset            | when set (any value but `0`/`false`), a run without `SERENA_BIN` fails instead of skipping; CI sets `1` |
| `SERENA_USAGE_REPORTING`   | unset (on)       | `false` disables the startup usage ping; `.mcp.json` sets it for this project |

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

The launcher also pins `--agent-interface tools`. That setting lives in
`~/.serena/serena_config.yml`; a fresh config (a CI runner's clean home) selects
the REPL interface, which exposes `serena_repl` instead of one tool per
operation, so `find_symbol` and the rest disappear while the server still starts.
This repository wants the per-operation tools, so the launcher asks for them
explicitly rather than inheriting whatever the machine configured.

The web dashboard follows `~/.serena/serena_config.yml`, which has
`web_dashboard: true` and `web_dashboard_open_on_launch: false`: it listens on
127.0.0.1 and opens no browser.

## Tests

```bash
pnpm serena:test        # node --test tools/serena/test/mcp-launcher.test.mjs
```

Wired into `pnpm tooling:check` and the verify gate's `tools/<name>/` row. The
argv, root-resolution and missing-binary tests always run. The live handshake
test skips unless `SERENA_BIN` points at an installed Serena, so locally it
runs only for a developer who has one. CI does not skip it: the
`serena-handshake` job in `.github/workflows/ci.yml` installs `serena-agent`
into a throwaway venv, exports `SERENA_BIN`, sets `SERENA_REQUIRE_HANDSHAKE=1`,
and runs this suite — so a job whose install went missing fails instead of
reporting green with the handshake silently skipped.
