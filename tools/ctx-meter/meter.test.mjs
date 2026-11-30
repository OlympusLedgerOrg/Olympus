// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import {
  MAX_TOOL_GROUPS,
  PrefixTracker,
  canonicalJson,
  TIMELINE_MAX_ROWS,
  createMeter,
  measureRequest,
  isLoopbackHost,
  parseUsage,
  safeLabel,
  upstreamUrl,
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

test("upstreamUrl keeps requests on the upstream origin", () => {
  const base = new URL("https://api.anthropic.com");
  assert.equal(
    upstreamUrl("/v1/messages?beta=1", base).href,
    "https://api.anthropic.com/v1/messages?beta=1",
  );
  for (const bad of [
    "http://evil.example/x",
    "//evil.example/x",
    "evil",
    "/\\evil.example",
    undefined,
  ]) {
    assert.throws(() => upstreamUrl(bad, base), /origin-form|backslash|escapes/, String(bad));
  }
  const prefixed = new URL("http://127.0.0.1:9/api");
  assert.equal(upstreamUrl("/v1/messages", prefixed).href, "http://127.0.0.1:9/api/v1/messages");
});

test("isLoopbackHost accepts loopback names with ports and rejects the rest", () => {
  for (const ok of ["127.0.0.1:8787", "localhost", "LOCALHOST:1", "[::1]:8787"]) {
    assert.ok(isLoopbackHost(ok), ok);
  }
  for (const bad of ["evil.example", "127.0.0.1.evil.example", "10.0.0.5:8787", "", undefined]) {
    assert.ok(!isLoopbackHost(bad), String(bad));
  }
});

test("request-controlled names are reduced to safe, bounded labels", () => {
  assert.equal(safeLabel('a b\n"c\u0000/../d'), "a_b__c__.._d");
  assert.equal(safeLabel("x".repeat(500)).length, 48);
  const m = measureRequest(
    body([{ role: "user", content: "x" }], {
      model: "evil\nmodel/../x",
      tools: Array.from({ length: MAX_TOOL_GROUPS + 10 }, (_, i) => ({ name: `mcp__srv${i}__t` })),
    }),
  );
  assert.match(m.model, /^[A-Za-z0-9._:-]+$/);
  assert.equal(Object.keys(m.tools_by_group).length, MAX_TOOL_GROUPS + 1);
  assert.ok(m.tools_by_group.other.count >= 10);
});

test("proxy rejects an absolute-form target (400) and a foreign Host header (403) without contacting upstream", async () => {
  let contacted = 0;
  const upstream = http.createServer((_req, res) => {
    contacted += 1;
    res.end("{}");
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const logPath = path.join(mkdtempSync(path.join(tmpdir(), "ctx-meter-")), "log.jsonl");
  const { server } = createMeter({
    upstream: `http://127.0.0.1:${upstream.address().port}`,
    logPath,
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  const raw = (requestLine, host) =>
    new Promise((resolve) => {
      const sock = net.connect(port, "127.0.0.1", () =>
        sock.write(`${requestLine}\r\nHost: ${host}\r\nConnection: close\r\n\r\n`),
      );
      let out = "";
      sock.on("data", (d) => (out += d));
      sock.on("close", () => resolve(out));
    });

  const absolute = await raw("GET http://evil.example/steal HTTP/1.1", `127.0.0.1:${port}`);
  assert.match(absolute, /^HTTP\/1\.1 400/, "absolute-form target must be refused");
  const foreign = await raw("GET /v1/models HTTP/1.1", "evil.example");
  assert.match(foreign, /^HTTP\/1\.1 403/, "non-loopback Host must be refused");
  server.close();
  upstream.close();
  assert.equal(contacted, 0);
});

test("moving cache_control markers is not a history rewrite", () => {
  const marked = (text, on) => ({
    role: "user",
    content: [{ type: "text", text, ...(on ? { cache_control: { type: "ephemeral" } } : {}) }],
  });
  const t = new PrefixTracker();
  // Turn 1: marker on the last message. Turn 2: same messages, marker moved to the new last one.
  const a = [marked("one", false), marked("two", true)];
  const b = [marked("one", false), marked("two", false), marked("three", true)];
  t.observe("s", measureRequest(body(a)));
  const r = t.observe("s", measureRequest(body(b)));
  assert.equal(r.prefix_broken, false);
  assert.equal(r.prefix_stable_msgs, 2);
  assert.equal(canonicalJson(marked("x", true)), canonicalJson(marked("x", false)));
  // A real content change under a marker is still caught.
  const c = [
    marked("one", false),
    marked("CHANGED", false),
    marked("three", false),
    marked("four", true),
  ];
  assert.equal(t.observe("s", measureRequest(body(c))).prefix_broken, true);
});

test("tools and system hashes ignore cache_control but notice real changes", () => {
  const sys = (text, on) => [
    { type: "text", text, ...(on ? { cache_control: { type: "ephemeral" } } : {}) },
  ];
  const m = [{ role: "user", content: "hi" }];
  const t = new PrefixTracker();
  t.observe("s", measureRequest(body(m, { system: sys("S", true) })));
  assert.equal(
    t.observe("s", measureRequest(body(m, { system: sys("S", false) }))).system_changed,
    false,
  );
  assert.equal(
    t.observe("s", measureRequest(body(m, { system: sys("S2", false) }))).system_changed,
    true,
  );
});

test("report takes the tools breakdown from the request with the most tools, not the first", () => {
  const side = JSON.stringify({
    total_bytes: 1,
    tools_count: 0,
    tools_est_tokens: 0,
    tools_by_group: {},
    usage: { input_tokens: 1 },
  });
  const main = JSON.stringify({
    total_bytes: 1,
    tools_count: 144,
    tools_est_tokens: 9999,
    tools_by_group: { serena: { count: 23, bytes: 4000 } },
    usage: { input_tokens: 1 },
  });
  const out = report(`${side}\n${main}\n`);
  assert.match(out, /most tools: ~9999 est\. tokens, 144 tools/);
  assert.match(out, /serena/);
});
