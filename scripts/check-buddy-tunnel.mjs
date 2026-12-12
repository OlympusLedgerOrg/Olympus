#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Regression check for the buddy tunnel boundary (audit Slice 7 H1).
//
// The documented buddy credential must be forwarding-only: a dedicated
// account, restricted authorized_keys options, an sshd Match block that
// permits opening only the API port, and host-key fingerprint comparison
// before first connect. A docs edit that drops any of those — or restores
// the blind `ssh-keyscan >> ~/.ssh/known_hosts` step — fails here.

import { readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

export const BUDDY_FILES = [
  ".env.peer.example",
  "docs/federation.md",
  "scripts/firewall-peer-mac.sh",
  "scripts/firewall-peer-windows.ps1",
];

// Every restriction must appear in the shipped setup text taken together.
const REQUIRED = [
  ["dedicated buddy account", "olympus-buddy"],
  ["authorized_keys restrict option", "restrict,port-forwarding"],
  ["permitopen loopback API", 'permitopen="127.0.0.1:8001"'],
  ["permitopen localhost API", 'permitopen="localhost:8001"'],
  ["forced command (no shell/scp)", 'command="exit"'],
  ["sshd Match block", "Match User olympus-buddy"],
  ["sshd local forwarding only", "AllowTcpForwarding local"],
  ["sshd PermitOpen API only", "PermitOpen 127.0.0.1:8001 localhost:8001"],
  ["sshd no TTY", "PermitTTY no"],
  ["sshd no agent forwarding", "AllowAgentForwarding no"],
  ["sshd no X11 forwarding", "X11Forwarding no"],
  ["sshd ForceCommand", "ForceCommand"],
  ["host fingerprint step", "ssh-keygen -lf"],
  ["strict host-key checking", "StrictHostKeyChecking=yes"],
  ["migration note for old keys", "remove the old unrestricted"],
];

// Patterns that must never come back: blind host-key trust, or tunneling
// as the operator's own account.
const FORBIDDEN = [
  [
    "blind ssh-keyscan append to known_hosts",
    /ssh-keyscan[^\n]*>>\s*~\/\.ssh\/known_hosts/,
  ],
  ["tunnel as operator Windows account", /<your-windows-username>@/],
  ["tunnel as generic host user", /<host-user>@/],
  ["tunnel as placeholder user", /ssh -N -L 18001:localhost:8001 <you>@/],
];

export function evaluateBuddySetup(texts) {
  const joined = Object.values(texts).join("\n");
  const problems = [];
  for (const [label, needle] of REQUIRED) {
    if (!joined.includes(needle)) {
      problems.push(`missing ${label}: expected ${JSON.stringify(needle)}`);
    }
  }
  for (const [label, pattern] of FORBIDDEN) {
    for (const [file, text] of Object.entries(texts)) {
      if (pattern.test(text)) {
        problems.push(`${file}: forbidden ${label} (${pattern})`);
      }
    }
  }
  // The tunnel command itself must name the dedicated account.
  if (!/ssh [^\n]*olympus-buddy@/.test(joined)) {
    problems.push("no tunnel command naming the olympus-buddy account");
  }
  return problems;
}

function main() {
  const root = process.cwd();
  const texts = {};
  for (const file of BUDDY_FILES) {
    texts[file] = readFileSync(path.join(root, file), "utf8");
  }
  const problems = evaluateBuddySetup(texts);
  if (problems.length > 0) {
    console.error("buddy tunnel check failed:");
    for (const problem of problems) console.error(`  - ${problem}`);
    process.exit(1);
  }
  console.log(
    `buddy tunnel check passed (${BUDDY_FILES.length} files, ` +
      `${REQUIRED.length} restrictions present, no blind keyscan)`,
  );
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
