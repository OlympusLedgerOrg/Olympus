# ctx-meter

A **measurement-only** loopback proxy for Claude Code's `/v1/messages` traffic.
It answers one question before anyone builds compaction: where do the input
tokens go, and is the prompt cache actually being reused?

It never edits a request or response — the body is forwarded byte-for-byte, so
it cannot change cache behaviour. Plain Node, no dependencies.

```bash
node tools/ctx-meter/meter.mjs                      # listens on 127.0.0.1:8787
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude     # in another shell
node tools/ctx-meter/meter.mjs --report             # summarise the log
```

PowerShell does not accept `VAR=value command`; set the variable first, in the
same window that starts `claude`:

```powershell
node tools/ctx-meter/meter.mjs                      # window 1: leave it open
$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787"   # window 2
claude
node tools/ctx-meter/meter.mjs --report             # window 3, same folder as window 1
```

Options: `--port`, `--upstream` (default `https://api.anthropic.com`), `--log`
(default `.olympus-logs/ctx-meter.jsonl`, gitignored); env `CTX_METER_PORT`,
`CTX_METER_UPSTREAM`, `CTX_METER_LOG`.

## What is logged (per request)

Sizes, counts, short hashes and API-reported `usage` only: total / `tools` /
`system` / `messages` / `tool_result` bytes, tool count and bytes **per MCP
server**, `cache_control` breakpoint count, and `input_tokens`,
`cache_read_input_tokens`, `cache_creation_input_tokens`, `output_tokens`.

It also compares each request with the previous one in the same conversation,
as hashes of the parsed JSON, ignoring `cache_control` markers (Claude Code
moves them between turns without changing the cached content). Raw bytes are
not compared, so whitespace or escape-form differences are not seen:
`prefix_broken` (an already-sent message changed — this busts the cache),
`tools_changed`, `system_changed`.

`--report` prints totals (cache-hit ratio, prefix / tools / system change
counts, per-server tool cost from the request with the most tools) and a per-request
timeline: messages, `tool_result` KB, cache read / created / uncached tokens,
hit %, and flags `P` (history rewritten), `T` (tools changed), `S` (system
changed). `c1`, `c2`, ... separate interleaved conversations such as the main
thread and subagents, and the P/T/S flags are tracked per conversation. Each
successful `/v1/messages` record carries a `conv` hash for this (parse-error and
upstream-unreachable records do not). The totals above the timeline aggregate
across all conversations. The
timeline shows the last 60 requests.

Never logged: message text, tool results, headers, API keys. A test asserts
this. Byte-to-token figures (`*_est_tokens`) are bytes/4 estimates; `usage` is
the ground truth.

## Limits

- Refuses (403) any request whose `Host` header is not loopback, and (400) any
  request target that is not an origin-form path (`/v1/...`): an absolute-form
  target or `//host/...` could otherwise redirect the forwarded request, and
  your API key, to another host.
- Request-controlled names (model, MCP server names) are reduced to
  `[A-Za-z0-9._:-]` labels, at most 64 distinct tool groups per request.
- Binds loopback only and forwards your credentials to `--upstream`, which must
  be `https` (plain `http` is accepted only on loopback, for tests).
- Forces `accept-encoding: identity` upstream so it can read `usage` from the
  stream; responses are streamed through unmodified.
- Conversation identity is a hash of `metadata.user_id` plus the first message;
  it is bounded to 256 conversations in memory.
- Not a compactor, router or schema stripper. Use the report to decide whether
  any of those are worth building.

## Troubleshooting

- **The proxy looks stuck.** It prints one startup line and then waits: that is
  normal. It logs to the file, not the terminal. Keep its window open; closing
  it makes `claude` fail with `ECONNREFUSED` while the variable is still set.
- **No log file.** `.olympus-logs/ctx-meter.jsonl` is relative to the folder you
  start the proxy from, and is created when the first `POST /v1/messages` request finishes (other
  requests are forwarded but not logged). Run
  `--report` from that same folder, or pass `--log <path>` to both.
- **`claude` sends nothing through the proxy.** `ANTHROPIC_BASE_URL` only
  applies to the shell where you set it. A `claude` started without it talks to
  the API directly and leaves no log, with no error. Print the variable back
  before starting `claude`.
- **Check the proxy without Claude Code.** Send a request with no API key; the
  API answers `401` and the proxy logs one row (`status 401`):

  ```powershell
  Invoke-WebRequest http://127.0.0.1:8787/v1/messages -Method POST -ContentType "application/json" -SkipHttpErrorCheck -Body '{"model":"test","messages":[{"role":"user","content":"hi"}]}' | Select-Object StatusCode
  ```
