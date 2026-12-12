#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";

import { evaluateBuddySetup } from "./check-buddy-tunnel.mjs";

const GOOD = {
  "setup.md": [
    "olympus-buddy",
    'restrict,port-forwarding,permitopen="127.0.0.1:8001",' +
      'permitopen="localhost:8001",command="exit" ssh-ed25519 AAAA buddy',
    "Match User olympus-buddy",
    "AllowTcpForwarding local",
    "PermitOpen 127.0.0.1:8001 localhost:8001",
    "PermitTTY no",
    "AllowAgentForwarding no",
    "X11Forwarding no",
    "ForceCommand cmd.exe /C exit 1",
    "ssh-keygen -lf host.pub",
    "ssh -o StrictHostKeyChecking=yes -N -L 18001:localhost:8001 " +
      "olympus-buddy@100.64.0.1",
    "remove the old unrestricted key",
  ].join("\n"),
};

test("restricted setup passes", () => {
  assert.deepEqual(evaluateBuddySetup(GOOD), []);
});

test("blind ssh-keyscan append is rejected", () => {
  const bad = {
    ...GOOD,
    "setup.md":
      GOOD["setup.md"] + "\nssh-keyscan 100.64.0.1 >> ~/.ssh/known_hosts",
  };
  const problems = evaluateBuddySetup(bad);
  assert.ok(problems.some((p) => p.includes("blind ssh-keyscan")));
});

test("tunnel as the operator account is rejected", () => {
  const bad = {
    ...GOOD,
    "setup.md":
      GOOD["setup.md"] +
      "\nssh -N -L 18001:localhost:8001 <your-windows-username>@100.64.0.1",
  };
  const problems = evaluateBuddySetup(bad);
  assert.ok(problems.some((p) => p.includes("operator Windows account")));
});

test("dropping a restriction is rejected by name", () => {
  const bad = {
    "setup.md": GOOD["setup.md"].replace("PermitTTY no", "PermitTTY yes"),
  };
  const problems = evaluateBuddySetup(bad);
  assert.ok(problems.some((p) => p.includes("sshd no TTY")));
});
