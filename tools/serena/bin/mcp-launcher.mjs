#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// stdio entry point for MCP clients. `.mcp.json` points here rather than
// straight at the `serena` executable for the same reason wiserepo has a
// launcher: an MCP client spawns `command` in ITS OWN working directory.
//
// Serena resolves its project from that directory (`--project-from-cwd` walks
// up to the nearest `.git`), so a client that starts elsewhere gets no project
// at all — the server comes up, every symbol tool fails, and Serena's own log
// records "No project root found from cwd=…". Pinning the cwd to this checkout
// removes that failure mode without committing a machine-specific path to
// `.mcp.json`.

import { spawn } from "node:child_process";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

// bin/mcp-launcher.mjs -> tools/serena/bin -> tools/serena -> tools -> repo root.
const MODULE_ROOT = path.resolve(fileURLToPath(new URL("../../..", import.meta.url)));

/**
 * The directory Serena runs in. SERENA_PROJECT_ROOT wins (a relative value
 * resolves against the caller's cwd, which is its documented meaning);
 * otherwise this file's own location decides.
 */
export function resolveLaunchRoot(env = process.env) {
  return path.resolve(env.SERENA_PROJECT_ROOT || MODULE_ROOT);
}

/**
 * The argv Serena is launched with. Exported so the test can pin the contract
 * without spawning a Python process.
 *
 * `--context ide` is Serena's single-project context, the documented choice for
 * per-workspace MCP configs: the project is fixed at startup instead of being
 * switched later through `activate_project`. `--project-from-cwd` is what the
 * pinned cwd below makes meaningful; without it Serena loads no project and
 * every symbol tool fails.
 *
 * `--agent-interface` is defaulted for the same reason: it must not depend on the
 * machine's `~/.serena/serena_config.yml`. A fresh config (CI's clean home)
 * picks the REPL interface, which exposes `serena_repl` instead of one tool per
 * operation, so `find_symbol` and the rest vanish while the server still starts.
 * `tools` is the default because `.mcp.json` promises the per-operation tools;
 * `SERENA_AGENT_INTERFACE=repl` opts into the REPL interface deliberately (the
 * README section on its cost explains the trade), and anything else fails
 * instead of falling back to whatever the machine configured.
 */
export const AGENT_INTERFACES = ["tools", "repl"];

/**
 * The `--agent-interface` value to launch with: `tools` unless
 * `SERENA_AGENT_INTERFACE` names another supported interface.
 *
 * Throws rather than defaulting: a typo would otherwise start a server with an
 * interface the client does not expect, which reads as "Serena has no symbol
 * tools" instead of "the setting is wrong".
 */
export function agentInterface(env = process.env) {
  const raw = (env.SERENA_AGENT_INTERFACE ?? "").trim();
  if (!raw) return "tools";
  if (!AGENT_INTERFACES.includes(raw)) {
    const error = new Error(
      `SERENA_AGENT_INTERFACE="${raw}" is not a supported interface ` +
        `(expected one of: ${AGENT_INTERFACES.join(", ")})`,
    );
    // Tagged so startServer reports this known configuration failure as advice
    // and lets anything unexpected keep its stack.
    error.code = "SERENA_AGENT_INTERFACE";
    throw error;
  }
  return raw;
}

export function serenaArgs(extraArgs = [], env = process.env) {
  return [
    "start-mcp-server",
    "--context",
    "ide",
    "--project-from-cwd",
    "--agent-interface",
    agentInterface(env),
    ...extraArgs,
  ];
}

/**
 * Start the Serena MCP server as a child process and return it.
 *
 * `stdio: "inherit"` is the transport: the client's pipes must pass straight
 * through, or the connection is dropped.
 *
 * Returns `null` without spawning when SERENA_AGENT_INTERFACE names an
 * unsupported interface, after writing the reason to stderr and setting a
 * non-zero exit code — an MCP client reads this process's exit as the server's.
 */
export function startServer({
  root = resolveLaunchRoot(),
  env = process.env,
  args = process.argv.slice(2),
} = {}) {
  const command = env.SERENA_BIN || "serena";

  let argv;
  try {
    argv = serenaArgs(args, env);
  } catch (err) {
    if (err?.code !== "SERENA_AGENT_INTERFACE") throw err;
    // A configuration error, not a crash: name the variable and the values it
    // accepts, and exit non-zero so the client reports a failed server start.
    process.stderr.write(`serena: ${err.message}\n`);
    process.exitCode = 1;
    return null;
  }

  const child = spawn(command, argv, {
    cwd: root,
    env,
    stdio: "inherit",
  });

  // A client shutting the server down signals THIS process, so the signal has
  // to be relayed: otherwise the child keeps a language server running after
  // the client has already recorded the server as stopped.
  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.on(signal, () => {
      child.kill(signal);
    });
  }

  child.on("error", (err) => {
    process.stderr.write(
      `serena: cannot start '${command}' — ${err.message}\n` +
        `serena: install it (pip install serena-agent, or the uv tool) or point ` +
        `SERENA_BIN at the executable.\n`,
    );
    process.exitCode = 1;
  });

  child.on("exit", (code) => {
    // Mirror the child's status: an MCP client reads this process's exit as the
    // server's, so exiting 0 on a crash would report a clean shutdown.
    process.exitCode = code ?? 1;
  });

  return child;
}

// Same import guard the wiserepo launcher uses, so a test can import the
// functions above without spawning a transport that waits for a client.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startServer();
}
