// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// The CLI (bin/wiserepo.mjs) and the MCP transport share runTool, but only the
// CLI was ever exercised: a broken stdio bootstrap, a tool schema the SDK
// rejects, or a handshake regression would not have failed a single test.
// This drives the real server over a real pipe.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { repoRoot } from "../src/repo.mjs";

const SERVER_PATH = fileURLToPath(new URL("../src/mcp-server.mjs", import.meta.url));

test(".mcp.json keeps the two-tool Ollama discovery subset", () => {
  const config = JSON.parse(readFileSync(join(repoRoot(), ".mcp.json"), "utf8"));
  const env = config.mcpServers.wiserepo.env;
  assert.equal(env.WISEREPO_MCP_TOOLS, "olympus_context,repo_qa");
  // The local tag is named once, in policy.json's models.defaults.local, and
  // derived by the backend. A second copy pinned here could drift from the
  // policy with no test noticing -- the drift this file used to encode.
  assert.equal(env.WISEREPO_OLLAMA_MODEL, undefined);
});

test("the default local model is derived from the policy, not repeated", async () => {
  const { DEFAULT_OLLAMA_MODEL } = await import("../src/backend.mjs");
  const { modelFor, loadPolicy } = await import("../../agent-policy/policy.mjs");
  const policy = loadPolicy();
  assert.equal(policy.models.defaults.local, DEFAULT_OLLAMA_MODEL);
  assert.equal(modelFor("local", "local", policy), DEFAULT_OLLAMA_MODEL);
  assert.equal(modelFor("unknown-client", "local", policy), DEFAULT_OLLAMA_MODEL);
});

test(
  "MCP stdio server completes a handshake, lists its tools and answers a no-model call",
  { timeout: 120_000 },
  async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [SERVER_PATH],
      cwd: repoRoot(),
      // Pin the full catalog so a WISEREPO_MCP_TOOLS inherited from the
      // developer's shell cannot turn this test into a subset test.
      env: { ...process.env, WISEREPO_MCP_TOOLS: "" },
      stderr: "ignore",
    });
    const client = new Client({ name: "wiserepo-test", version: "0.0.0" }, { capabilities: {} });
    try {
      await client.connect(transport);

      const { tools } = await client.listTools();
      const names = tools.map((tool) => tool.name);
      for (const expected of [
        "repo_qa",
        "review_diff",
        "summarize",
        "olympus_context",
        "circuit_status",
        "check_invariants",
      ]) {
        assert.ok(names.includes(expected), `missing tool "${expected}" in ${names.join(", ")}`);
      }

      // olympus_context needs no model, so this works with no daemon and proves
      // the request/response path end to end rather than just the handshake.
      const result = await client.callTool({ name: "olympus_context", arguments: {} });
      const text = result.content?.[0]?.text ?? "";
      assert.match(
        text,
        /context\.json|"project"/,
        `unexpected tool output: ${text.slice(0, 200)}`,
      );
    } finally {
      await client.close();
    }
  },
);

test("MCP stdio server exposes only the configured tool subset", { timeout: 120_000 }, async () => {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [SERVER_PATH],
    cwd: repoRoot(),
    env: { ...process.env, WISEREPO_MCP_TOOLS: "olympus_context,repo_qa" },
    stderr: "ignore",
  });
  const client = new Client(
    { name: "wiserepo-subset-test", version: "0.0.0" },
    { capabilities: {} },
  );
  try {
    await client.connect(transport);

    const { tools } = await client.listTools();
    assert.deepEqual(
      tools.map((tool) => tool.name),
      ["olympus_context", "repo_qa"],
    );

    // A tool outside the allowlist is not merely hidden from tools/list: a
    // caller that names it directly is refused rather than paying for context
    // it was never shown.
    const hidden = await client.callTool({ name: "circuit_status", arguments: {} });
    assert.equal(hidden.isError, true);
    const hiddenText = hidden.content?.[0]?.text ?? "";
    assert.match(hiddenText, /not exposed|WISEREPO_MCP_TOOLS/);

    const visible = await client.callTool({ name: "olympus_context", arguments: {} });
    assert.ok(!visible.isError, visible.content?.[0]?.text ?? "olympus_context failed");
  } finally {
    await client.close();
  }
});
