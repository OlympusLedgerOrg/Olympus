#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Pre-work orientation hook.
 *
 * AGENTS.md's "First job on this repo" asks an agent to run four no-model
 * commands before touching anything. Nothing enforced it, so a session can
 * start editing without knowing the version, the pinned constants, whether the
 * circuit artifacts are real or placeholders, or which tier the task belongs
 * to. This hook runs three of the four on the first edit or build of a session
 * — the fourth, `verify-gate --dry-run`, plans checks for a diff that does not
 * exist yet — and hands back a ten-line digest.
 *
 * The three it runs:
 *   node tools/wiserepo/bin/wiserepo.mjs context
 *   node tools/wiserepo/bin/wiserepo.mjs circuits
 *   node tools/model-router/route.mjs "<the impending task>" [--paths ...]
 *
 * It is informational and always exits 0: a hook that blocks a tool call when
 * tooling is missing turns a convenience into an outage. No model is called,
 * nothing leaves the machine, and the full outputs are written to
 * `.olympus-logs/prework/runs/` (gitignored) so the digest stays cheap.
 *
 * Usage:
 *   node tools/prework/prework.mjs --stdin --claude-json     # how the hook calls it
 *   node tools/prework/prework.mjs --force                   # ignore the session mark
 *   node tools/prework/prework.mjs --task "fix the pager" --paths app/public-ui/src/pager.js
 *
 * stdin is read only when `--stdin` is passed: a hook host pipes one JSON object
 * and closes, but a terminal or a runner whose stdin stays open would otherwise
 * block the command forever.
 */

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, readdirSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

/**
 * Tools whose first use in a session means the tree is about to change.
 *
 * One set for every host: Claude Code names its edit tools Edit/MultiEdit/
 * Write/NotebookEdit, Freebuff names them str_replace/write_file/apply_patch.
 * A host whose names are missing here is silently ignored, which is why the
 * tests drive the real names rather than only the first host's.
 */
const EDIT_TOOLS = new Set([
  "Edit",
  "MultiEdit",
  "Write",
  "NotebookEdit",
  "str_replace",
  "write_file",
  "apply_patch",
]);

/** Tools that run a shell command. */
const SHELL_TOOLS = new Set(["Bash", "run_terminal_command"]);

/** Shell commands worth orienting before; anything else is not a bigger task. */
const BUILD_COMMAND = /^(?:cargo|pnpm|npm|node\s+tools\/|bash\s+scripts\/|git\s+commit)\b/;

const COMMAND_TIMEOUT_MS = 20_000;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const ANONYMOUS_TTL_MS = 30 * 60 * 1000;
const RUN_RETENTION_MS = 14 * 24 * 60 * 60 * 1000;
const STATE_PARTS = [".olympus-logs", "prework"];

function firstLine(error) {
  const lines = String(error?.stderr ?? "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  // Node puts a stack frame first when a require() fails, so the first line of
  // stderr is usually useless ("node:internal/modules/cjs/loader:1607"). Prefer
  // the Error line, then the first line that is neither a frame nor internals.
  const useful =
    lines.find((line) => /^[A-Za-z]*Error:\s/.test(line)) ??
    lines.find((line) => !line.startsWith("at ") && !line.startsWith("node:internal")) ??
    String(error?.message ?? "failed");
  return (
    useful
      .replace(/^[A-Za-z]*Error:\s*/, "")
      .split(/\r?\n/)[0]
      .slice(0, 160) || "failed"
  );
}

function asJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** Repo-relative path, or "" when the file is outside the checkout. */
export function relativize(cwd, file) {
  if (!file || typeof file !== "string") return "";
  const relative = path.relative(cwd, path.resolve(cwd, file));
  if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) return "";
  return relative.split(path.sep).join("/");
}

/** The edited path, under whichever name the host uses. */
function fileOf(input) {
  const candidates = [
    input.file_path,
    input.notebook_path,
    input.path,
    input.operation?.path,
    input.operation?.file_path,
  ];
  return candidates.find((value) => typeof value === "string" && value) ?? "";
}

/**
 * The first command in a shell line that counts as a build or test step.
 *
 * A shell line is not one command: `cd app && pnpm build` and
 * `API_KEY=… cargo build` start with something that is not the build, and the
 * prefix-anchored test alone would skip both.
 */
export function buildCommandIn(command) {
  for (const segment of String(command).split(/&&|\|\||;/)) {
    const stripped = segment
      .trim()
      .replace(/^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+/, "")
      .trim();
    if (BUILD_COMMAND.test(stripped)) return stripped;
  }
  return "";
}

/**
 * Decide whether this tool call is the start of a bigger task.
 *
 * An empty payload means the host registered the hook without Claude Code's
 * JSON stdin, so there is nothing to filter on and orienting is the safe
 * default; `tool_name` absent from a real payload is the manual run.
 */
export function planFor(payload = {}, cwd = process.cwd()) {
  // Field names differ by host: Claude Code sends tool_name/tool_input, other
  // hosts send tool/input or tool/arguments. Guessing one of them means a hook
  // that silently never fires, so accept all three.
  const named = payload.tool_name ?? payload.tool;
  const tool = typeof named === "string" ? named : "";
  const input = payload.tool_input ?? payload.input ?? payload.arguments ?? {};

  if (EDIT_TOOLS.has(tool)) {
    const raw = fileOf(input);
    const file = relativize(cwd, raw);
    const where = file || (raw ? `${path.basename(raw)} (outside the checkout)` : "a file");
    return { run: true, task: `pre-work: edit ${where}`, paths: file ? [file] : [] };
  }

  if (SHELL_TOOLS.has(tool)) {
    const build = buildCommandIn(typeof input.command === "string" ? input.command : "");
    if (!build) return { run: false };
    return { run: true, task: `pre-work: ${build.slice(0, 160)}`, paths: [] };
  }

  if (tool) return { run: false };
  return { run: true, task: "pre-work: orientation", paths: [] };
}

/** The digest an agent actually needs, from the three full outputs. */
export function buildDigest({ context, circuits, route, task, logPath, failures = [] }) {
  const lines = ["[prework] orientation before the first change — no model was called."];

  if (context) {
    const constants = context.critical_constants ?? {};
    const pinned = ["LAZY_DEPTH", "CANOPY_RECOMPUTE_CAP", "node_prefix", "empty_leaf_prefix"]
      .filter((key) => constants[key] !== undefined)
      .map((key) => `${key}=${constants[key]}`);
    const version = [context.project, context.version].filter(Boolean).join(" ");
    lines.push(`project: ${version || "unknown"}`);
    if (pinned.length > 0) lines.push(`pinned: ${pinned.join("  ")}`);
    const leaves = Array.isArray(context.leaf_hash_implementations)
      ? context.leaf_hash_implementations.length
      : 0;
    lines.push(
      `facts: ${Object.keys(constants).length} constants, ${leaves} leaf-hash implementations` +
        " (full text: node tools/wiserepo/bin/wiserepo.mjs context)",
    );
  } else {
    lines.push("project: unavailable (wiserepo context did not answer)");
  }

  const summary = circuits?.summary;
  if (summary) {
    const pending = Object.entries(circuits.circuits ?? {})
      .filter(([, entry]) => entry && entry.ready !== true)
      .map(([name]) => name);
    // setup_command is null now that the Groth16 ceremony is retired
    // (ADR-0045); say so rather than printing a command that cannot run.
    const setup = summary.setup_needed
      ? ` — ${summary.setup_command ?? "ceremony retired (ADR-0045)"}`
      : "";
    lines.push(
      `circuits: ${summary.ready}/${summary.total} ready` +
        (pending.length > 0 ? ` (pending: ${pending.join(", ")})` : "") +
        setup,
    );
  } else {
    lines.push("circuits: unavailable");
  }

  if (route) {
    const model = route.model ? `, ${route.model}` : "";
    const verdict = route.allowed ? "local model allowed" : "local model not used";
    lines.push(
      `route: ${task} -> tier ${route.tier} (${route.agent}${model}); ${verdict}: ${route.policyReason}`,
    );
  } else {
    lines.push(`route: unavailable for "${task}"`);
  }

  for (const failure of failures) lines.push(`skipped: ${failure}`);
  if (logPath) lines.push(`outputs: ${logPath}`);
  lines.push("next: open only the files this task touches; run the gate before a commit.");
  return lines.join("\n");
}

function defaultExec(file, args, options) {
  return execFileSync(file, args, {
    ...options,
    encoding: "utf8",
    timeout: COMMAND_TIMEOUT_MS,
    maxBuffer: 4 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

/**
 * Run the three commands and return the digest plus the full log.
 *
 * `exec` is injectable so the tests never spawn a process.
 */
function orient({
  cwd = process.cwd(),
  task = "pre-work: orientation",
  paths = [],
  exec = defaultExec,
  logPath,
} = {}) {
  const node = process.execPath;
  const failures = [];
  const transcript = [`# prework ${new Date().toISOString()}`, `# task: ${task}`];

  const run = (label, argv, { required = true } = {}) => {
    transcript.push(`$ node ${argv.join(" ")}`);
    try {
      const stdout = exec(node, argv, { cwd });
      transcript.push(String(stdout ?? "").trim());
      return String(stdout ?? "");
    } catch (error) {
      const reason = firstLine(error);
      transcript.push(`# ${label} failed: ${reason}`);
      if (required) failures.push(`${label}: ${reason}`);
      return "";
    }
  };

  const context =
    asJson(run("context", ["tools/wiserepo/bin/wiserepo.mjs", "context"]))?.data ?? null;
  const circuits = asJson(run("circuits", ["tools/wiserepo/bin/wiserepo.mjs", "circuits"])) ?? null;

  const routeArgv = ["tools/model-router/route.mjs", task];
  if (paths.length > 0) routeArgv.push("--paths", paths.join(","));
  const route = asJson(run("route", routeArgv, { required: false })) ?? null;

  if (logPath) {
    try {
      mkdirSync(path.dirname(logPath), { recursive: true });
      writeFileSync(logPath, `${transcript.join("\n")}\n`, "utf8");
    } catch {
      logPath = undefined;
    }
  }

  return { text: buildDigest({ context, circuits, route, task, logPath, failures }) };
}

/**
 * Session key used for the once-per-session mark.
 *
 * Claude Code supplies `session_id`; a host that sends nothing gets a 30-minute
 * window instead, so an unparsed payload cannot re-run the hook on every call.
 */
export function sessionKeyFor(payload = {}, env = process.env) {
  const raw = payload.session_id ?? env.CLAUDE_SESSION_ID ?? "";
  const cleaned = String(raw)
    .replace(/[^A-Za-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return cleaned || "anonymous";
}

function markerPath(stateDir, key) {
  return path.join(stateDir, "state", `${key}.json`);
}

function alreadyRan(stateDir, key, now, ttl) {
  const file = markerPath(stateDir, key);
  try {
    // The stored timestamp, not the file mtime: mtime can land fractionally
    // ahead of `now` on a coarse filesystem clock, which would read as "not yet
    // run" and fire the hook twice in one session.
    const { at } = JSON.parse(readFileSync(file, "utf8"));
    const age = now.getTime() - Date.parse(at);
    return Number.isFinite(age) && age > -5 * 60 * 1000 && age < ttl;
  } catch {
    return false;
  }
}

/**
 * Take the session's single run.
 *
 * `wx` makes the claim atomic, so two edits issued in one message cannot both
 * run the three commands and inject the digest twice; the loser exits silent.
 * A stale mark is replaced rather than left to suppress the session.
 */
function writeMarker(file, now, flag = "w") {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify({ at: now.toISOString() })}\n`, { encoding: "utf8", flag });
}

export function claim(stateDir, key, now, ttl) {
  const file = markerPath(stateDir, key);
  try {
    writeMarker(file, now, "wx");
    return true;
  } catch (error) {
    if (error?.code !== "EEXIST") return false;
  }
  if (alreadyRan(stateDir, key, now, ttl)) return false;
  try {
    writeMarker(file, now);
    return true;
  } catch {
    return false;
  }
}

/** Drop old state marks and run logs; ignore anything unexpected. */
export function pruneDir(dir, now, extension) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(extension)) continue;
    const file = path.join(dir, entry.name);
    try {
      if (now.getTime() - statSync(file).mtimeMs > RUN_RETENTION_MS) unlinkSync(file);
    } catch {
      // A file we cannot inspect is not worth failing the hook over.
    }
  }
}

function valueOf(argv, flag) {
  const index = argv.indexOf(flag);
  if (index === -1) return undefined;
  return argv[index + 1];
}

/**
 * CLI entry point, returning instead of exiting so tests can call it.
 *
 * Returns `{ code, stdout, stderr }`; `code` is always 0.
 */
export function preworkCli({
  argv = [],
  stdinText = "",
  cwd = process.cwd(),
  exec = defaultExec,
  env = process.env,
  now = () => new Date(),
} = {}) {
  const force = argv.includes("--force");
  const claudeJson = argv.includes("--claude-json");
  if (env.PREWORK_DISABLE && env.PREWORK_DISABLE !== "0")
    return { code: 0, stdout: "", stderr: "" };

  const payload = asJson(stdinText) ?? {};
  const explicitTask = valueOf(argv, "--task");
  const explicitPaths = String(valueOf(argv, "--paths") ?? "")
    .split(",")
    .filter(Boolean);
  const plan = explicitTask
    ? { run: true, task: explicitTask, paths: explicitPaths }
    : planFor(payload, cwd);
  if (!plan.run) return { code: 0, stdout: "", stderr: "" };

  const stateDir = path.join(cwd, ...STATE_PARTS);
  const key = sessionKeyFor(payload, env);
  const ttl = key === "anonymous" ? ANONYMOUS_TTL_MS : SESSION_TTL_MS;
  const stamp = now();
  if (!force) {
    if (alreadyRan(stateDir, key, stamp, ttl)) return { code: 0, stdout: "", stderr: "" };
    if (!claim(stateDir, key, stamp, ttl)) return { code: 0, stdout: "", stderr: "" };
  }

  const fileName = `${key}-${stamp.toISOString().replace(/[:.]/g, "-")}.log`;
  const logPath = path.join(stateDir, "runs", fileName);
  const result = orient({ cwd, task: plan.task, paths: plan.paths, exec, logPath });

  try {
    if (force) writeMarker(markerPath(stateDir, key), stamp);
    pruneDir(path.join(stateDir, "runs"), stamp, ".log");
    pruneDir(path.join(stateDir, "state"), stamp, ".json");
  } catch {
    // Orientation still happened; only the bookkeeping was lost.
  }

  const stdout = claudeJson
    ? JSON.stringify({
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          additionalContext: result.text,
        },
      })
    : result.text;
  return { code: 0, stdout: `${stdout}\n`, stderr: "" };
}

function readStdin() {
  if (process.stdin.isTTY) return "";
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // Anchor to the checkout this file lives in, not the caller's cwd: a hook
  // spawned from elsewhere must still read the repo's facts and write its log
  // under this tree.
  const repoRoot = path.resolve(import.meta.dirname, "..", "..");
  const argv = process.argv.slice(2);
  const result = preworkCli({
    argv,
    cwd: repoRoot,
    stdinText: argv.includes("--stdin") ? readStdin() : "",
  });
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  process.exitCode = result.code;
}
