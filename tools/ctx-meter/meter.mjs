#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * ctx-meter: a measurement-only pass-through proxy for `/v1/messages`.
 *
 * Point Claude Code at it (`ANTHROPIC_BASE_URL=http://127.0.0.1:8787`) and it
 * records, per request, how big each part of the payload is and whether the
 * prompt-cache prefix stayed stable. It NEVER edits a request or a response:
 * the body is forwarded byte-for-byte, so it cannot perturb prompt caching.
 *
 * Privacy: the log holds sizes, counts, hashes and token usage only — never
 * message text, tool results, headers or credentials. Olympus source never
 * leaves the machine through this tool (it binds loopback and only talks to the
 * configured upstream, which is the API Claude Code was already using).
 *
 * The point is to see real numbers before building any compaction: how much
 * of every request is `tools` (per MCP server), how much is old tool results,
 * and how often the cached prefix is actually reused.
 */

import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

export const DEFAULT_PORT = 8787;
export const DEFAULT_UPSTREAM = "https://api.anthropic.com";
export const DEFAULT_LOG = ".olympus-logs/ctx-meter.jsonl";

// Hop-by-hop headers (RFC 9110 §7.6.1) plus the ones this proxy must own.
const DROP_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "upgrade",
  "te",
  "trailer",
  "accept-encoding", // forced to identity so the response can be tee'd and parsed
]);
const DROP_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "transfer-encoding",
  "content-encoding",
  "content-length",
]);

/** Upstream must be https, or plain http only on loopback (tests). */
export function validateUpstream(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`invalid upstream URL: ${raw}`);
  }
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new Error(`upstream must be https (or http on loopback): ${raw}`);
  }
  return url;
}

/**
 * JSON for hashing, without `cache_control` markers. Claude Code moves these
 * onto the newest messages every turn; that changes the JSON of earlier
 * messages without changing the cached content, so hashing them would report
 * a "history rewrite" on every turn.
 */
export const canonicalJson = (v) =>
  JSON.stringify(v, (k, x) => (k === "cache_control" ? undefined : x));

const sha = (s) => createHash("sha256").update(s).digest("hex").slice(0, 12);
const bytes = (v) => (v === undefined ? 0 : Buffer.byteLength(JSON.stringify(v)));
// Rough planning figure only; the API's own `usage` is the ground truth.
const estTokens = (n) => Math.ceil(n / 4);

/**
 * Request-controlled text must not reach the log verbatim: reduce it to a short
 * label from a fixed alphabet. (JSON encoding already prevents line injection;
 * this also bounds size and keeps the log to data we chose to record.)
 */
export function safeLabel(value, max = 48) {
  return String(value ?? "")
    .replace(/[^A-Za-z0-9._:-]/g, "_")
    .slice(0, max);
}

/** `mcp__serena__find_symbol` -> `serena`; built-ins group as `builtin`. */
export function toolGroup(name) {
  const m = /^mcp__(.+?)__/.exec(typeof name === "string" ? name : "");
  return m ? safeLabel(m[1]) : "builtin";
}

/** Distinct tool groups kept per request; the rest fold into `other`. */
export const MAX_TOOL_GROUPS = 64;

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

/** True when the Host header names this machine (blocks DNS-rebinding use). */
export function isLoopbackHost(hostHeader) {
  if (typeof hostHeader !== "string") return false;
  const m = /^(\[[^\]]+\]|[^:]+)(?::\d+)?$/.exec(hostHeader.trim().toLowerCase());
  return m !== null && LOOPBACK_HOSTS.has(m[1]);
}

/**
 * Upstream URL for an incoming request target. Only origin-form paths are
 * accepted, and the result must stay on the configured upstream origin:
 * `new URL(target, base)` alone would let an absolute-form target
 * (`http://elsewhere/...`) or `//host/...` replace the upstream host.
 */
export function upstreamUrl(target, base) {
  if (typeof target !== "string" || !target.startsWith("/") || target.startsWith("//")) {
    throw new Error("request target must be an origin-form path");
  }
  if (target.includes("\\")) throw new Error("backslash in request target");
  const url = new URL(base.origin + base.pathname.replace(/\/$/, "") + target);
  if (url.origin !== base.origin) throw new Error("request target escapes the upstream origin");
  return url;
}

function blockList(content) {
  return Array.isArray(content) ? content : [];
}

/**
 * Size breakdown of a parsed `/v1/messages` request. Pure; no I/O.
 * @param {object} body parsed request JSON
 */
export function measureRequest(body) {
  const tools = Array.isArray(body.tools) ? body.tools : [];
  const byGroup = {};
  for (const t of tools) {
    let g = toolGroup(t?.name);
    if (!(g in byGroup) && Object.keys(byGroup).length >= MAX_TOOL_GROUPS) g = "other";
    const e = (byGroup[g] ??= { count: 0, bytes: 0 });
    e.count += 1;
    e.bytes += bytes(t);
  }

  const messages = Array.isArray(body.messages) ? body.messages : [];
  let toolResultBytes = 0;
  let toolResultCount = 0;
  let cacheBreakpoints = 0;
  const countBreakpoints = (v) => {
    if (v && typeof v === "object") {
      if (v.cache_control) cacheBreakpoints += 1;
      for (const c of Array.isArray(v) ? v : Object.values(v)) countBreakpoints(c);
    }
  };
  for (const m of messages) {
    for (const b of blockList(m.content)) {
      if (b?.type === "tool_result") {
        toolResultCount += 1;
        toolResultBytes += bytes(b.content);
      }
    }
  }
  countBreakpoints(body.system);
  countBreakpoints(tools);
  countBreakpoints(messages);

  return {
    model: body.model == null ? null : safeLabel(body.model, 64),
    stream: body.stream === true,
    total_bytes: bytes(body),
    tools_count: tools.length,
    tools_bytes: bytes(tools),
    tools_est_tokens: estTokens(bytes(tools)),
    tools_by_group: byGroup,
    system_bytes: bytes(body.system),
    messages_count: messages.length,
    messages_bytes: bytes(messages),
    tool_result_count: toolResultCount,
    tool_result_bytes: toolResultBytes,
    cache_breakpoints: cacheBreakpoints,
    tools_hash: sha(canonicalJson(tools)),
    system_hash: sha(canonicalJson(body.system ?? null)),
    _message_hashes: messages.map((m) => sha(canonicalJson(m))),
  };
}

/**
 * Tracks, per conversation, how much of the previous request's message prefix
 * is identical in the next one, compared as hashes of the re-serialised parsed
 * JSON, ignoring `cache_control` markers (so whitespace or escape-form
 * differences in the raw body are not seen). A drop below the previous length means
 * something upstream of the tail was rewritten — the thing that busts the cache.
 */
export class PrefixTracker {
  #last = new Map();
  /** Bounded so a long-lived proxy cannot grow without limit. */
  constructor(maxSessions = 256) {
    this.maxSessions = maxSessions;
  }

  /** Conversation key: stable across turns, never reveals content. */
  static sessionKey(body, hashes) {
    const uid = body?.metadata?.user_id;
    return sha(`${uid ?? ""}|${hashes[0] ?? ""}`);
  }

  observe(key, m) {
    const prev = this.#last.get(key);
    let result = {
      prefix_stable_msgs: 0,
      prefix_broken: false,
      tools_changed: false,
      system_changed: false,
    };
    if (prev) {
      let i = 0;
      const n = Math.min(prev.hashes.length, m._message_hashes.length);
      while (i < n && prev.hashes[i] === m._message_hashes[i]) i += 1;
      result = {
        prefix_stable_msgs: i,
        // Breaking before the previous request's last message = history rewrite.
        prefix_broken: i < prev.hashes.length,
        tools_changed: prev.tools_hash !== m.tools_hash,
        system_changed: prev.system_hash !== m.system_hash,
      };
    }
    this.#last.delete(key);
    this.#last.set(key, {
      hashes: m._message_hashes,
      tools_hash: m.tools_hash,
      system_hash: m.system_hash,
    });
    if (this.#last.size > this.maxSessions) this.#last.delete(this.#last.keys().next().value);
    return result;
  }
}

/** Pulls `usage` out of a non-streaming JSON body or an SSE transcript. */
export function parseUsage(text, contentType = "") {
  const usage = {};
  const merge = (u) => {
    if (!u || typeof u !== "object") return;
    for (const k of [
      "input_tokens",
      "output_tokens",
      "cache_read_input_tokens",
      "cache_creation_input_tokens",
    ]) {
      if (Number.isFinite(u[k])) usage[k] = u[k];
    }
  };
  if (contentType.includes("text/event-stream")) {
    for (const line of text.split("\n")) {
      if (!line.startsWith("data:")) continue;
      try {
        const ev = JSON.parse(line.slice(5));
        if (ev.type === "message_start") merge(ev.message?.usage);
        else if (ev.type === "message_delta") merge(ev.usage);
      } catch {
        /* partial or non-JSON line: skip */
      }
    }
  } else {
    try {
      merge(JSON.parse(text).usage);
    } catch {
      /* not JSON (e.g. an error page): no usage */
    }
  }
  return usage;
}

export function createMeter({
  upstream = DEFAULT_UPSTREAM,
  logPath = DEFAULT_LOG,
  fetchImpl = fetch,
  now = () => new Date().toISOString(),
} = {}) {
  const base = validateUpstream(upstream);
  const tracker = new PrefixTracker();
  mkdirSync(path.dirname(logPath), { recursive: true });
  const log = (rec) => appendFileSync(logPath, `${JSON.stringify(rec)}\n`);

  const server = http.createServer(async (req, res) => {
    if (!isLoopbackHost(req.headers.host)) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "ctx-meter: Host header must be loopback" }));
      return;
    }
    let target;
    try {
      target = upstreamUrl(req.url, base);
    } catch (err) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: `ctx-meter: ${err.message}` }));
      return;
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);

    let measured = null;
    let flow = {};
    if (req.method === "POST" && req.url?.split("?")[0] === "/v1/messages") {
      try {
        const parsed = JSON.parse(body.toString("utf8"));
        measured = measureRequest(parsed);
        const conv = PrefixTracker.sessionKey(parsed, measured._message_hashes);
        flow = { conv, ...tracker.observe(conv, measured) };
      } catch {
        measured = { parse_error: true, total_bytes: body.length };
      }
    }

    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (!DROP_REQUEST_HEADERS.has(k) && v !== undefined) headers[k] = v;
    }
    headers["accept-encoding"] = "identity";

    const started = Date.now();
    let upstreamRes;
    try {
      upstreamRes = await fetchImpl(target, {
        method: req.method,
        headers,
        body: ["GET", "HEAD"].includes(req.method) ? undefined : body,
        duplex: "half",
      });
    } catch (err) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(
        JSON.stringify({ error: "ctx-meter: upstream unreachable", detail: String(err.message) }),
      );
      if (measured) log({ ts: now(), error: "upstream_unreachable", ...strip(measured) });
      return;
    }

    const outHeaders = {};
    upstreamRes.headers.forEach((v, k) => {
      if (!DROP_RESPONSE_HEADERS.has(k)) outHeaders[k] = v;
    });
    res.writeHead(upstreamRes.status, outHeaders);

    const ct = upstreamRes.headers.get("content-type") ?? "";
    const tee = [];
    try {
      for await (const chunk of upstreamRes.body ?? []) {
        if (measured) tee.push(chunk);
        res.write(chunk);
      }
    } finally {
      res.end();
    }

    if (measured) {
      const usage = parseUsage(Buffer.concat(tee).toString("utf8"), ct);
      log({
        ts: now(),
        status: upstreamRes.status,
        latency_ms: Date.now() - started,
        ...strip(measured),
        ...flow,
        usage,
      });
    }
  });

  return { server, tracker };
}

/** Drops the internal per-message hash list from a log record. */
function strip({ _message_hashes, ...rest }) {
  return rest;
}

/** Summarises a JSONL log into a human report. */
export function report(jsonl) {
  const rows = jsonl
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l))
    .filter((r) => r.usage);
  if (!rows.length) return "no measured requests yet\n";
  const sum = (f) => rows.reduce((a, r) => a + (f(r) || 0), 0);
  const read = sum((r) => r.usage.cache_read_input_tokens);
  const created = sum((r) => r.usage.cache_creation_input_tokens);
  const fresh = sum((r) => r.usage.input_tokens);
  const denom = read + created + fresh;
  // Side requests (title generation etc.) carry no tools array, so the first
  // logged request is not representative: use the one with the most tools.
  const first = rows.reduce(
    (a, r) => ((r.tools_count ?? 0) > (a.tools_count ?? 0) ? r : a),
    rows[0],
  );
  const groups = Object.entries(first.tools_by_group ?? {}).sort((a, b) => b[1].bytes - a.bytes);
  const broken = rows.filter((r) => r.prefix_broken).length;
  const toolsChanged = rows.filter((r) => r.tools_changed).length;
  const systemChanged = rows.filter((r) => r.system_changed).length;
  const lines = [
    `requests measured:      ${rows.length}`,
    `cache read / input:     ${denom ? ((100 * read) / denom).toFixed(1) : "n/a"}%  (read ${read}, created ${created}, uncached ${fresh})`,
    `history prefix rewrites ${broken}   tools-array changes ${toolsChanged}   system changes ${systemChanged}   (each busts the cache)`,
    `tool_result share:      ${(
      (100 * sum((r) => r.tool_result_bytes)) /
      Math.max(
        1,
        sum((r) => r.total_bytes),
      )
    ).toFixed(1)}% of request bytes`,
    "",
    `tools array on the request with the most tools: ~${first.tools_est_tokens} est. tokens, ${first.tools_count} tools`,
    ...groups.map(
      ([g, e]) =>
        `  ${g.padEnd(20)} ${String(e.count).padStart(3)} tools  ${String(e.bytes).padStart(7)} bytes  ~${estTokens(e.bytes)} tok`,
    ),
    "",
    ...timeline(rows),
  ];
  return `${lines.join("\n")}\n`;
}

export const TIMELINE_MAX_ROWS = 60;

/**
 * Per-request table, oldest first (the last TIMELINE_MAX_ROWS if longer).
 * `conv` separates interleaved conversations (main thread vs subagents).
 * Flags: P = an already-sent message changed, T = tools array changed,
 * S = system prompt changed. The first request of a conversation has no
 * predecessor, so it never carries a flag.
 */
export function timeline(rows) {
  const shown = rows.slice(-TIMELINE_MAX_ROWS);
  const convs = [...new Set(rows.map((r) => r.conv ?? "-"))];
  const head = "turn  conv  msgs  tool_result_kb      read   created  uncached   hit%  flags";
  const out = ["timeline (flags: P=history rewritten, T=tools changed, S=system changed)", head];
  const offset = rows.length - shown.length;
  if (offset > 0) out.push(`  ... ${offset} earlier request(s) omitted`);
  shown.forEach((r, i) => {
    const u = r.usage;
    const read = u.cache_read_input_tokens ?? 0;
    const created = u.cache_creation_input_tokens ?? 0;
    const fresh = u.input_tokens ?? 0;
    const total = read + created + fresh;
    const flags =
      (r.prefix_broken ? "P" : "") + (r.tools_changed ? "T" : "") + (r.system_changed ? "S" : "");
    out.push(
      [
        String(offset + i + 1).padStart(4),
        `c${convs.indexOf(r.conv ?? "-") + 1}`.padStart(5),
        String(r.messages_count ?? 0).padStart(5),
        ((r.tool_result_bytes ?? 0) / 1024).toFixed(1).padStart(14),
        String(read).padStart(9),
        String(created).padStart(9),
        String(fresh).padStart(9),
        (total ? ((100 * read) / total).toFixed(0) : "-").padStart(6),
        `  ${flags || "-"}`,
      ].join(" "),
    );
  });
  return out;
}

export function main(argv = process.argv.slice(2), env = process.env) {
  const arg = (name, dflt) => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : dflt;
  };
  const logPath = arg("--log", env.CTX_METER_LOG ?? DEFAULT_LOG);
  if (argv.includes("--report")) {
    if (!existsSync(logPath)) {
      process.stderr.write(`no log at ${logPath}\n`);
      return 1;
    }
    process.stdout.write(report(readFileSync(logPath, "utf8")));
    return 0;
  }
  const port = Number(arg("--port", env.CTX_METER_PORT ?? DEFAULT_PORT));
  const upstream = arg("--upstream", env.CTX_METER_UPSTREAM ?? DEFAULT_UPSTREAM);
  const { server } = createMeter({ upstream, logPath });
  // Loopback only: this proxy forwards credentials and must never be reachable off-host.
  server.listen(port, "127.0.0.1", () => {
    process.stderr.write(
      `ctx-meter on http://127.0.0.1:${port} -> ${upstream}, logging to ${logPath}\n`,
    );
  });
  return null;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const code = main();
  if (code !== null) process.exit(code);
}
