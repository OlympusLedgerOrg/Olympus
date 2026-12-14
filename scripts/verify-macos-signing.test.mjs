#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Exercises scripts/verify-macos-signing.sh on any host by putting stub
// `codesign`, `spctl`, `xcrun` and `hdiutil` first on PATH. The stubs answer
// the way the real tools do for a Developer ID signed, notarized, stapled app,
// and each FAKE_* variable breaks one property; every one must fail the check.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("./verify-macos-signing.sh", import.meta.url));
const TEAM_ID = "ABCDE12345";
const APP = "Olympus Ledger.app";

const STUBS = {
  codesign: `#!/usr/bin/env bash
if [ "$1" = "--verify" ]; then
  [ -z "\${FAKE_BAD_SIGNATURE:-}" ] || { echo "code object is not signed at all" >&2; exit 1; }
  exit 0
fi
authority="Developer ID Application: Olympus Ledger (\${FAKE_TEAM:-${TEAM_ID}})"
[ -z "\${FAKE_ADHOC:-}" ] || authority=""
flags="0x10000(runtime)"
[ -z "\${FAKE_NO_RUNTIME:-}" ] || flags="0x0(none)"
{
  echo "Executable=$2/Contents/MacOS/olympus-desktop"
  echo "CodeDirectory v=20500 size=1234 flags=$flags hashes=30+7 location=embedded"
  [ -z "$authority" ] || echo "Authority=$authority"
  echo "Authority=Developer ID Certification Authority"
  echo "TeamIdentifier=\${FAKE_TEAM:-${TEAM_ID}}"
} >&2
`,
  spctl: `#!/usr/bin/env bash
if [ -n "\${FAKE_REJECTED:-}" ]; then echo "$4: rejected" >&2; exit 3; fi
echo "$4: accepted" >&2
if [ -n "\${FAKE_NOT_NOTARIZED:-}" ]; then echo "source=Developer ID" >&2; else echo "source=Notarized Developer ID" >&2; fi
`,
  xcrun: `#!/usr/bin/env bash
[ "$1 $2" = "stapler validate" ] || exit 64
[ -z "\${FAKE_NO_STAPLE:-}" ] || { echo "does not have a ticket stapled to it" >&2; exit 65; }
echo "The validate action worked!"
`,
  // attach: populate the mount point the script chose with the dmg's app.
  hdiutil: `#!/usr/bin/env bash
if [ "$1" = "attach" ]; then
  mount=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "-mountpoint" ]; then mount="$2"; shift; fi
    shift
  done
  [ -z "\${FAKE_DMG_EMPTY:-}" ] && mkdir -p "$mount/${APP}/Contents"
  exit 0
fi
exit 0
`,
};

const fixture = ({ tarballs = 1, dmgs = 1 } = {}) => {
  const root = mkdtempSync(path.join(tmpdir(), "olympus-macos-signing-"));
  const bin = path.join(root, "bin");
  mkdirSync(bin);
  for (const [name, body] of Object.entries(STUBS)) {
    writeFileSync(path.join(bin, name), body);
    chmodSync(path.join(bin, name), 0o755);
  }
  const bundle = path.join(root, "bundle");
  mkdirSync(path.join(bundle, "macos"), { recursive: true });
  mkdirSync(path.join(bundle, "dmg"), { recursive: true });
  const staging = path.join(root, "staging");
  mkdirSync(path.join(staging, APP, "Contents"), { recursive: true });
  for (let i = 0; i < tarballs; i += 1) {
    execFileSync("tar", [
      "-czf",
      path.join(bundle, "macos", `Olympus Ledger${i || ""}.app.tar.gz`),
      "-C",
      staging,
      APP,
    ]);
  }
  for (let i = 0; i < dmgs; i += 1) {
    writeFileSync(path.join(bundle, "dmg", `Olympus Ledger_0.10.0_aarch64${i || ""}.dmg`), "dmg");
  }
  return { root, bin, bundle };
};

const run = (fx, env = {}, teamId = TEAM_ID) =>
  spawnSync("bash", [SCRIPT, fx.bundle, teamId], {
    encoding: "utf8",
    env: { ...process.env, ...env, PATH: `${fx.bin}${path.delimiter}${process.env.PATH}` },
  });

const withFixture = (options, body) => {
  const fx = fixture(options);
  try {
    body(fx);
  } finally {
    rmSync(fx.root, { recursive: true, force: true });
  }
};

test("accepts a Developer ID signed, notarized, stapled tarball and dmg", () => {
  withFixture({}, (fx) => {
    const result = run(fx);
    assert.equal(result.status, 0, result.stderr);
    assert.match(
      result.stdout,
      /\.app\.tar\.gz is signed by team ABCDE12345, notarized and stapled/,
    );
    assert.match(result.stdout, /\.dmg is signed by team ABCDE12345, notarized and stapled/);
  });
});

for (const [name, env, reason] of [
  [
    "an unsigned or broken signature",
    { FAKE_BAD_SIGNATURE: "1" },
    /code signature does not verify/,
  ],
  ["an ad-hoc or non-Developer ID signature", { FAKE_ADHOC: "1" }, /Developer ID Application/],
  ["another team's signature", { FAKE_TEAM: "ZZZZZ99999" }, /team other than APPLE_TEAM_ID/],
  ["a signature without the hardened runtime", { FAKE_NO_RUNTIME: "1" }, /hardened runtime/],
  ["a Gatekeeper rejection", { FAKE_REJECTED: "1" }, /Gatekeeper rejects/],
  ["a signed but un-notarized app", { FAKE_NOT_NOTARIZED: "1" }, /not as notarized/],
  ["a missing stapled ticket", { FAKE_NO_STAPLE: "1" }, /stapled notarization ticket/],
  ["a dmg without an app", { FAKE_DMG_EMPTY: "1" }, /exactly one \.app in .*\.dmg/],
]) {
  test(`fails closed on ${name}`, () => {
    withFixture({}, (fx) => {
      const result = run(fx, env);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, reason);
    });
  });
}

test("fails closed when an artifact is missing or duplicated", () => {
  withFixture({ dmgs: 0 }, (fx) =>
    assert.match(run(fx).stderr, /exactly one \.dmg installer, found 0/),
  );
  withFixture({ dmgs: 2 }, (fx) =>
    assert.match(run(fx).stderr, /exactly one \.dmg installer, found 2/),
  );
  withFixture({ tarballs: 0 }, (fx) =>
    assert.match(run(fx).stderr, /exactly one updater \.app\.tar\.gz, found 0/),
  );
});

test("refuses a malformed team identifier", () => {
  withFixture({}, (fx) => {
    for (const teamId of ["", "abcde12345", "ABCDE1234"]) {
      const result = run(fx, {}, teamId);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /10-character Apple team identifier/);
    }
  });
});
