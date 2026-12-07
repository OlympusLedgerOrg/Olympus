#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Host shim for the pre-work hook.
 *
 * Copy this file somewhere permanent outside the checkout (for example
 * `~/.agents/olympus-prework.mjs`), set PREWORK_ROOT or the default path below,
 * and point the host's pre-tool hook at it:
 *
 *   node "C:/Users/you/.agents/olympus-prework.mjs"
 *
 * It exists because a user-level hook outlives a branch switch: the script it
 * forwards to lives only on branches that carry `tools/prework`, so this exits
 * 0 when that script is absent instead of failing on every edit. It also pins
 * the working directory to the checkout, because the tool reads and writes
 * repo-relative paths, and forwards the host payload when there is one.
 *
 * Extra arguments are forwarded too, so a hook command like
 * `node olympus-prework.mjs --claude-json` pins the reply format. Without a
 * flag, the shim asks for Claude Code's `hookSpecificOutput` envelope when the
 * payload carries Claude Code's `hook_event_name` and for plain text otherwise;
 * PREWORK_CLAUDE_JSON=1 / =0 forces either choice.
 *
 * stdin is read for at most 250 ms. A host that sends a payload gets per-tool
 * filtering; a host that sends nothing runs with a fixed task rather than
 * hanging on an open pipe.
 */

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";

const root = process.env.PREWORK_ROOT || "C:/path/to/Olympus";
const entry = `${root}/tools/prework/prework.mjs`;

if (!existsSync(entry)) process.exit(0);

process.stdin.setEncoding("utf8");
let input = "";
let started = false;

/**
 * Which reply format the host expects.
 *
 * Claude Code sends `hook_event_name` in its payload and requires the
 * `hookSpecificOutput` envelope; the other hosts that call this shim take the
 * plain-text digest. A copy of the shim outlives a host upgrade, so the guess
 * can be forced either way with PREWORK_CLAUDE_JSON.
 */
function wantsClaudeJson(payloadText) {
  const override = process.env.PREWORK_CLAUDE_JSON;
  if (override) return override !== "0";
  try {
    const payload = JSON.parse(payloadText);
    return typeof payload?.hook_event_name === "string";
  } catch {
    return false;
  }
}

function run() {
  if (started) return;
  started = true;
  const args = [entry, ...process.argv.slice(2)];
  if (input.trim()) args.push("--stdin");
  else args.push("--task", "before a code change");
  if (wantsClaudeJson(input) && !args.includes("--claude-json")) args.push("--claude-json");
  const result = spawnSync(process.execPath, args, {
    cwd: root,
    input,
    stdio: ["pipe", "inherit", "inherit"],
  });
  process.exit(result.status ?? 0);
}

process.stdin.on("data", (chunk) => {
  input += chunk;
});
process.stdin.on("end", run);
setTimeout(run, 250);
