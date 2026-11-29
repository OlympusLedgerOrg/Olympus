// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import {
  PrefixTracker,
  TIMELINE_MAX_ROWS,
  createMeter,
  measureRequest,
  parseUsage,
  report,
  timeline,
  toolGroup,
  validateUpstream,
} from "./meter.mjs";

const body = (messages, extra = {}) => ({
  model: "m",
  system: "sys",
  tools: [
    { name: "Read", description: "r" },
    { name: "mcp__serena__find_symbol", description: "x".repeat(100) },
    { name: "mcp__serena__get_symbols", description: "y" },
  ],
  messages,
  ...extra,
});

test("toolGroup splits MCP server from built-ins", () => {
  assert.equal(toolGroup("mcp__serena__find_symbol"), "serena");
  assert.equal(toolGroup("Read"), "builtin");
});

test("measureRequest attributes tool bytes per group and counts tool_results", () => {
  const m = measureRequest(
    body([
      { role: "user", content: "hi" },
      {
        role: "user",
        content: [{ type: "tool_result", tool_use_id: "a", content: "z".repeat(50) }],
      },
    ]),
  );
  assert.equal(m.tools_count, 3);
  assert.equal(m.tools_by_group.serena.count, 2);
  assert.ok(m.tools_by_group.serena.bytes > m.tools_by_group.builtin.bytes);
  assert.equal(m.tool_result_count, 1);
  assert.ok(m.tool_result_bytes >= 50);
});

test("measureRequest counts cache_control breakpoints anywhere in the payload", () => {
  const m = measureRequest(
    body(
      [
        {
          role: "user",
          content: [{ type: "text", text: "t", cache_control: { type: "ephemeral" } }],
        },
      ],
      {
        system: [{ type: "text", text: "s", cache_control: { type: "ephemeral" } }],
      },
    ),
  );
  assert.equal(m.cache_breakpoints, 2);
});

test("PrefixTracker: appending is stable; rewriting an old message is flagged", () => {
  const t = new PrefixTracker();
  const a = [
    { role: "user", content: "one" },
    { role: "assistant", content: "two" },
  ];
  const k = "s";
  const first = measureRequest(body(a));
  assert.equal(t.observe(k, first).prefix_broken, false);

  const appended = measureRequest(body([...a, { role: "user", content: "three" }]));
  const r2 = t.observe(k, appended);
  assert.equal(r2.prefix_broken, false);
  assert.equal(r2.prefix_stable_msgs, 2);

  // An earlier tool_result is replaced by a stub: the cache-busting case.
  const rewritten = measureRequest(
    body([
      { role: "user", content: "one" },
      { role: "assistant", content: "COMPACTED" },
      { role: "user", content: "three" },
      { role: "user", content: "four" },
    ]),
  );
  const r3 = t.observe(k, rewritten);
  assert.equal(r3.prefix_broken, true);
  assert.equal(r3.prefix_stable_msgs, 1);
});

test("PrefixTracker flags a changed tools array", () => {
  const t = new PrefixTracker();
  const msgs = [{ role: "user", content: "hi" }];
  t.observe("s", measureRequest(body(msgs)));
  const changed = measureRequest(body(msgs, { tools: [{ name: "Read" }] }));
  assert.equal(t.observe("s", changed).tools_changed, true);
});

test("PrefixTracker is bounded", () => {
  const t = new PrefixTracker(2);
  for (const k of ["a", "b", "c"])
    t.observe(k, measureRequest(body([{ role: "user", content: k }])));
  assert.equal(
    t.observe("a", measureRequest(body([{ role: "user", content: "a" }]))).prefix_stable_msgs,
    0,
  );
});

test("parseUsage reads SSE and plain JSON", () => {
  const sse =
    'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":5,"cache_read_input_tokens":900,"cache_creation_input_tokens":10,"output_tokens":1}}}\n\n' +
    'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":42}}\n\n';
  assert.deepEqual(parseUsage(sse, "text/event-stream"), {
    input_tokens: 5,
    cache_read_input_tokens: 900,
    cache_creation_input_tokens: 10,
    output_tokens: 42,
  });
  assert.deepEqual(parseUsage('{"usage":{"input_tokens":3}}', "application/json"), {
    input_tokens: 3,
  });
  assert.deepEqual(parseUsage("<html>", "text/html"), {});
});

test("validateUpstream rejects plain http off loopback", () => {
  assert.throws(() => validateUpstream("http://example.com"), /https/);
  assert.throws(() => validateUpstream("nonsense"), /invalid/);
  assert.ok(validateUpstream("http://127.0.0.1:9"));
  assert.ok(validateUpstream("https://api.anthropic.com"));
});

test("report summarises cache hit ratio and per-group tool cost", () => {
  const row = (extra) =>
    JSON.stringify({
      total_bytes: 1000,
      tool_result_bytes: 250,
      tools_est_tokens: 77,
      tools_count: 3,
      tools_by_group: { serena: { count: 2, bytes: 400 }, builtin: { count: 1, bytes: 40 } },
      usage: { input_tokens: 10, cache_read_input_tokens: 80, cache_creation_input_tokens: 10 },
      ...extra,
    });
  const out = report(`${row({})}\n${row({ prefix_broken: true })}\n`);
  assert.match(out, /requests measured:\s+2/);
  assert.match(out, /80\.0%/);
  assert.match(out, /history prefix rewrites 1/);
  assert.match(out, /serena/);
});

const trow = (extra = {}) => ({
  messages_count: 4,
  tool_result_bytes: 2048,
  usage: { input_tokens: 10, cache_read_input_tokens: 80, cache_creation_input_tokens: 10 },
  ...extra,
});

test("report counts system changes alongside prefix and tools changes", () => {
  const rows = [
    trow(),
    trow({ system_changed: true }),
    trow({ tools_changed: true, system_changed: true }),
  ];
  const out = report(
    rows.map((r) => JSON.stringify({ total_bytes: 1, tools_by_group: {}, ...r })).join("\n"),
  );
  assert.match(out, /system changes 2/);
  assert.match(out, /tools-array changes 1/);
});

test("timeline shows one row per request with P/T/S flags and per-row hit ratio", () => {
  const lines = timeline([
    trow({ conv: "aaa" }),
    trow({ conv: "aaa", prefix_broken: true, tools_changed: true, system_changed: true }),
    trow({ conv: "bbb", usage: { input_tokens: 100 } }),
  ]);
  const body = lines.slice(2);
  assert.equal(body.length, 3);
  assert.match(body[0], /c1/);
  assert.match(body[0], /80\s+-$/, "clean first row has no flags and 80% hit");
  assert.match(body[1], /PTS$/);
  assert.match(body[2], /c2/);
  assert.match(body[2], /0\s+-$/, "all-uncached row is 0% hit");
});

test("timeline caps long logs and says how many rows it omitted", () => {
  const rows = Array.from({ length: TIMELINE_MAX_ROWS + 5 }, () => trow());
  const lines = timeline(rows);
  assert.match(lines[2], /5 earlier request\(s\) omitted/);
  assert.equal(lines.length, 3 + TIMELINE_MAX_ROWS);
  assert.match(lines[3], /^\s+6 /);
});

/** End to end: real loopback upstream, request forwarded byte-for-byte, log has no content. */
test("proxy forwards untouched, streams the reply, and logs sizes but no text", async () => {
  const secret = "TOP-SECRET-FILE-CONTENTS";
  let seen;
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    seen = {
      body: Buffer.concat(chunks).toString(),
      auth: req.headers["x-api-key"],
      enc: req.headers["accept-encoding"],
    };
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.write(
      'data: {"type":"message_start","message":{"usage":{"input_tokens":7,"cache_read_input_tokens":123}}}\n\n',
    );
    res.end('data: {"type":"message_delta","usage":{"output_tokens":9}}\n\n');
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const logPath = path.join(mkdtempSync(path.join(tmpdir(), "ctx-meter-")), "log.jsonl");
  const { server } = createMeter({
    upstream: `http://127.0.0.1:${upstream.address().port}`,
    logPath,
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));

  const payload = JSON.stringify(body([{ role: "user", content: secret }]));
  const res = await fetch(`http://127.0.0.1:${server.address().port}/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": "sk-test-key" },
    body: payload,
  });
  const text = await res.text();
  server.close();
  upstream.close();

  assert.equal(seen.body, payload, "request body must be forwarded byte-for-byte");
  assert.equal(seen.auth, "sk-test-key");
  assert.equal(seen.enc, "identity");
  assert.match(text, /message_start/);

  const logged = readFileSync(logPath, "utf8");
  const rec = JSON.parse(logged.trim());
  assert.equal(rec.usage.cache_read_input_tokens, 123);
  assert.equal(rec.usage.output_tokens, 9);
  assert.equal(rec.tools_count, 3);
  assert.match(rec.conv, /^[0-9a-f]{12}$/, "conversation id is a hash, not content");
  assert.ok(!logged.includes(secret), "log must not contain message text");
  assert.ok(!logged.includes("sk-test-key"), "log must not contain credentials");
});

test("unreachable upstream yields 502, not a crash", async () => {
  const logPath = path.join(mkdtempSync(path.join(tmpdir(), "ctx-meter-")), "log.jsonl");
  const { server } = createMeter({ upstream: "http://127.0.0.1:1", logPath });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const res = await fetch(`http://127.0.0.1:${server.address().port}/v1/messages`, {
    method: "POST",
    body: JSON.stringify(body([{ role: "user", content: "x" }])),
  });
  server.close();
  assert.equal(res.status, 502);
});
