#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { stageReleaseAssets, verifyReleaseAssets } from "./release-assets.mjs";

const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const TAG = "v1.2.3";
const VERIFY_RELEASE = fileURLToPath(new URL("./verify-release.sh", import.meta.url));

const TARGET_FILES = new Map([
  ["x86_64-pc-windows-msvc", ["Olympus Ledger.msi", "Olympus-setup.exe"]],
  ["x86_64-apple-darwin", ["Olympus-x64.dmg"]],
  ["aarch64-apple-darwin", ["Olympus-arm64.dmg"]],
  ["x86_64-unknown-linux-gnu", ["olympus.deb", "olympus.AppImage", "olympus.rpm"]],
]);

const targetSbom = (target) => ({
  bomFormat: "CycloneDX",
  metadata: {
    component: { name: "olympus-desktop" },
    properties: [{ name: "cdx:rustc:sbom:target:triple", value: target }],
  },
});

const RUST_PREDICATES = [...TARGET_FILES.keys()].map(targetSbom);
const FRONTEND_PREDICATE = {
  bomFormat: "CycloneDX",
  metadata: { component: { name: "public-ui" } },
};
const LEGACY_RUST = {
  bomFormat: "CycloneDX",
  metadata: { component: { name: "olympus-desktop" } },
};

const fixture = () => {
  const root = mkdtempSync(path.join(tmpdir(), "olympus-release-assets-"));
  const input = path.join(root, "input");
  const sbom = path.join(root, "sbom");
  const output = path.join(root, "publish");
  mkdirSync(input);
  mkdirSync(sbom);

  for (const [target, files] of TARGET_FILES) {
    const targetDirectory = path.join(input, `olympus-${target}`);
    const bundleDirectory = path.join(targetDirectory, "bundle-output");
    mkdirSync(bundleDirectory, { recursive: true });
    for (const file of files) {
      writeFileSync(path.join(bundleDirectory, file), `${target}/${file}\n`);
    }
  }
  for (const target of TARGET_FILES.keys()) {
    writeFileSync(
      path.join(sbom, `${target}--olympus-desktop.cdx.json`),
      JSON.stringify(targetSbom(target)),
    );
  }
  writeFileSync(path.join(sbom, "public-ui.cdx.json"), JSON.stringify(FRONTEND_PREDICATE));

  return { root, input, sbom, output };
};

const stageFixture = (dirs) =>
  stageReleaseAssets({
    input: dirs.input,
    sbom: dirs.sbom,
    output: dirs.output,
    tag: TAG,
    commit: COMMIT,
    installerChecksums: path.join(dirs.root, "INSTALLER_SHA256SUMS"),
  });

test("stages and verifies a complete deterministic release asset set", () => {
  const dirs = fixture();
  try {
    const staged = stageFixture(dirs);
    const verified = path.join(dirs.root, "verified");
    const result = verifyReleaseAssets({
      input: dirs.output,
      output: verified,
      tag: TAG,
      commit: COMMIT,
    });

    assert.equal(result.releaseTag, TAG);
    assert.deepEqual(result, staged);
    assert.equal(staged.format, "olympus-release-assets/v2");
    for (const target of TARGET_FILES.keys()) {
      const installers = staged.assets.filter(
        (asset) => asset.kind === "installer" && asset.target === target,
      );
      const checksums = readFileSync(
        path.join(dirs.root, `INSTALLER_SHA256SUMS.${target}`),
        "utf8",
      );
      assert.equal(
        checksums,
        `${installers.map((asset) => `${asset.sha256}  ${asset.name}`).join("\n")}\n`,
      );
    }
    assert.match(
      readFileSync(path.join(dirs.output, "SHA256SUMS"), "utf8"),
      /RELEASE_ASSETS\.json/,
    );
    assert.equal(readFileSync(path.join(verified, "RELEASE_ASSETS.json"), "utf8").length > 0, true);
    execFileSync("bash", [VERIFY_RELEASE, "--dir", dirs.output, "--level", "1"], {
      stdio: "pipe",
    });
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

const VERIFY_RELEASE_PS1 = fileURLToPath(new URL("./verify-release.ps1", import.meta.url));

const DEFAULT_PREDICATES = [...RUST_PREDICATES, FRONTEND_PREDICATE];

// verify-release.ps1 is the Windows verifier, so it is exercised wherever pwsh
// exists. GitHub-hosted runners ship pwsh and set CI=true, so in CI (or with
// OLYMPUS_REQUIRE_PWSH=1) a missing pwsh fails the suite instead of silently
// skipping every PowerShell case.
const PWSH = (() => {
  try {
    execFileSync("pwsh", ["-NoLogo", "-NoProfile", "-Command", "exit 0"], { stdio: "pipe" });
    return "pwsh";
  } catch {
    return null;
  }
})();
const RUNNERS = PWSH ? ["sh", "ps1"] : ["sh"];

test("pwsh is available in CI and wherever OLYMPUS_REQUIRE_PWSH=1", () => {
  if (process.env.CI === "true" || process.env.OLYMPUS_REQUIRE_PWSH === "1") {
    assert.ok(PWSH, "pwsh is required here but is not on PATH");
  }
});

// The shell verifier's long options, mapped to the PowerShell parameters.
const PS1_PARAMS = { "--level": "-Level", "--tag": "-Tag", "--channel": "-Channel" };

// Runs a verifier against a staged release with a stub `gh` that logs one argv
// entry per line, then returns the logged calls (one per artifact). The stub
// answers a CycloneDX query with `predicates` as its verified attestations.
// The PowerShell run gets its own bin directory holding only gh.ps1, so the
// command resolves the same way on Linux and Windows.
const runVerifyWithFakeGh = (
  dirs,
  extraArgs,
  { runner = "sh", predicates = DEFAULT_PREDICATES } = {},
) => {
  const bin = path.join(dirs.root, `bin-${runner}`);
  const log = path.join(dirs.root, "gh.log");
  const predicatesFile = path.join(dirs.root, "gh-predicates.json");
  mkdirSync(bin, { recursive: true });
  const writePredicates = (file, values) =>
    writeFileSync(
      file,
      JSON.stringify(
        values.map((predicate) => ({ verificationResult: { statement: { predicate } } })),
      ),
    );
  writePredicates(predicatesFile, predicates);
  for (const target of TARGET_FILES.keys()) {
    writePredicates(
      `${predicatesFile}.${target}`,
      predicates.filter((predicate) => {
        const triple = predicate.metadata?.properties?.find(
          (property) => property.name === "cdx:rustc:sbom:target:triple",
        );
        return !triple || triple.value === target;
      }),
    );
  }
  if (runner === "sh") {
    const fakeGh = path.join(bin, "gh");
    writeFileSync(
      fakeGh,
      `#!/usr/bin/env bash
printf "%s\\0" "$@" >> "$GH_LOG"
printf "\\n" >> "$GH_LOG"
for arg in "$@"; do
  if [ "$arg" = "https://cyclonedx.org/bom" ]; then
    artifact=\${3##*/}
    target=\${artifact%%--*}
    cat "$GH_FAKE_PREDICATES.$target"
  fi
done
`,
    );
    chmodSync(fakeGh, 0o755);
  } else {
    writeFileSync(
      path.join(bin, "gh.ps1"),
      `$line = (($args | ForEach-Object { "$_" + [char]0 }) -join "") + "\`n"
[System.IO.File]::AppendAllText($env:GH_LOG, $line)
if ($args -contains "https://cyclonedx.org/bom") {
    $target = ([System.IO.Path]::GetFileName($args[2]) -split '--', 2)[0]
  Write-Output ([System.IO.File]::ReadAllText("$env:GH_FAKE_PREDICATES.$target"))
}
exit 0
`,
    );
  }
  rmSync(log, { force: true });

  const [command, args] =
    runner === "sh"
      ? ["bash", [VERIFY_RELEASE, "--dir", dirs.output, ...extraArgs]]
      : [
          PWSH,
          [
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            VERIFY_RELEASE_PS1,
            "-Dir",
            dirs.output,
            ...extraArgs.map((arg) => PS1_PARAMS[arg] ?? arg),
          ],
        ];
  execFileSync(command, args, {
    env: {
      ...process.env,
      GH_LOG: log,
      GH_FAKE_PREDICATES: predicatesFile,
      // `path.delimiter`, not a literal ":" — the separator is ";" on Windows,
      // where a ":"-joined value makes the whole PATH unresolvable and the
      // stub `gh` below is never found.
      PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    },
    stdio: "pipe",
  });

  return readFileSync(log, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => line.split("\0").filter((arg) => arg !== ""));
};

const flagValue = (argv, flag) => {
  const index = argv.indexOf(flag);
  assert.notEqual(index, -1, `missing ${flag} in: gh ${argv.join(" ")}`);
  return argv[index + 1];
};

// Real SubjectAlternativeName values: the preview one is copied from the
// certificate on preview-v0.10.0-rc.4's dmg attestation.
const RELEASE_SAN =
  "https://github.com/OlympusLedgerOrg/Olympus/.github/workflows/tauri-release.yml@refs/tags/v1.2.3";
const PREVIEW_SAN =
  "https://github.com/OlympusLedgerOrg/Olympus/.github/workflows/tauri-preview.yml@refs/tags/preview-v0.10.0-rc.4";
const DISPATCH_SAN =
  "https://github.com/OlympusLedgerOrg/Olympus/.github/workflows/tauri-release.yml@refs/heads/main";

for (const runner of RUNNERS) {
  test(`${runner}: level 2 verifies provenance for the manifest and all SBOMs`, () => {
    const dirs = fixture();
    try {
      stageFixture(dirs);
      const calls = runVerifyWithFakeGh(dirs, ["--level", "2"], { runner });
      const verified = calls.map((argv) => path.basename(argv[2]));
      assert.ok(verified.includes("RELEASE_ASSETS.json"));
      for (const target of TARGET_FILES.keys())
        assert.ok(verified.includes(`${target}--olympus-desktop.cdx.json`));
      assert.ok(verified.includes("public-ui.cdx.json"));
      assert.ok(verified.every((name) => !/SHA256SUMS/.test(name)));
      assert.ok(calls.every((argv) => !argv.includes("--predicate-type")));
    } finally {
      rmSync(dirs.root, { recursive: true, force: true });
    }
  });

  test(`${runner}: level 3 verifies target-specific and frontend CycloneDX predicates`, () => {
    const dirs = fixture();
    try {
      stageFixture(dirs);
      const calls = runVerifyWithFakeGh(dirs, ["--level", "3", "--tag", TAG], { runner });
      const sbomCalls = calls.filter((argv) => argv.includes("--predicate-type"));
      // Every installer in the fixture's matrix is checked, not merely one.
      const installerCount = [...TARGET_FILES.values()].flat().length;
      assert.equal(sbomCalls.length, installerCount);
      for (const argv of sbomCalls) {
        assert.equal(flagValue(argv, "--predicate-type"), "https://cyclonedx.org/bom");
        assert.equal(flagValue(argv, "--format"), "json");
        assert.equal(flagValue(argv, "--source-ref"), `refs/tags/${TAG}`);
        assert.doesNotMatch(argv[2], /(?:RELEASE_ASSETS\.json|\.cdx\.json)$/);
      }
      assert.throws(
        () =>
          runVerifyWithFakeGh(dirs, ["--level", "3"], {
            runner,
            predicates: RUST_PREDICATES,
          }),
        (error) => {
          assert.match(error.message, /no verified CycloneDX attestation predicate matches/i);
          assert.match(error.message, /public-ui\.cdx\.json/i);
          return true;
        },
      );
    } finally {
      rmSync(dirs.root, { recursive: true, force: true });
    }
  });

  test(`${runner}: level 3 rejects a different target's Rust predicate`, () => {
    const dirs = fixture();
    try {
      stageFixture(dirs);
      const missing = "aarch64-apple-darwin";
      assert.throws(
        () =>
          runVerifyWithFakeGh(dirs, ["--level", "3"], {
            runner,
            predicates: DEFAULT_PREDICATES.filter(
              (predicate) => predicate.metadata?.properties?.[0]?.value !== missing,
            ),
          }),
        (error) => {
          assert.match(error.message, /no verified CycloneDX attestation predicate matches/i);
          assert.match(error.message, /aarch64-apple-darwin--olympus-desktop\.cdx\.json/i);
          return true;
        },
      );
    } finally {
      rmSync(dirs.root, { recursive: true, force: true });
    }
  });

  test(`${runner}: historical v1 two-SBOM releases still verify`, () => {
    const dirs = fixture();
    try {
      const manifest = stageFixture(dirs);
      const digest = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");
      for (const asset of manifest.assets.filter(
        (asset) => asset.kind === "sbom" && asset.target,
      )) {
        rmSync(path.join(dirs.output, asset.name));
      }
      manifest.assets = manifest.assets.filter((asset) => asset.kind !== "sbom" || !asset.target);
      const name = "olympus-desktop.cdx.json";
      const rustPath = path.join(dirs.output, name);
      writeFileSync(rustPath, JSON.stringify(LEGACY_RUST));
      manifest.assets.push({
        name,
        kind: "sbom",
        sha256: digest(rustPath),
        size: readFileSync(rustPath).length,
      });
      manifest.format = "olympus-release-assets/v1";
      const manifestPath = path.join(dirs.output, "RELEASE_ASSETS.json");
      writeFileSync(manifestPath, JSON.stringify(manifest));
      const sums = [
        ...manifest.assets.map((asset) => `${asset.sha256}  ${asset.name}`),
        `${digest(manifestPath)}  RELEASE_ASSETS.json`,
      ];
      writeFileSync(path.join(dirs.output, "SHA256SUMS"), `${sums.join("\n")}\n`);
      verifyReleaseAssets({ input: dirs.output, tag: TAG });
      runVerifyWithFakeGh(dirs, ["--level", "3"], {
        runner,
        predicates: [LEGACY_RUST, FRONTEND_PREDICATE],
      });
    } finally {
      rmSync(dirs.root, { recursive: true, force: true });
    }
  });

  test(`${runner}: level 3 refuses a manifest without a recognized format`, () => {
    const dirs = fixture();
    try {
      const manifest = stageFixture(dirs);
      delete manifest.format;
      const file = path.join(dirs.output, "RELEASE_ASSETS.json");
      writeFileSync(file, JSON.stringify(manifest));
      const digest = createHash("sha256").update(readFileSync(file)).digest("hex");
      const sums = path.join(dirs.output, "SHA256SUMS");
      writeFileSync(
        sums,
        readFileSync(sums, "utf8").replace(
          /^\w{64}  RELEASE_ASSETS\.json$/m,
          `${digest}  RELEASE_ASSETS.json`,
        ),
      );
      assert.throws(
        () => runVerifyWithFakeGh(dirs, ["--level", "3"], { runner }),
        /unsupported release manifest format/i,
      );
    } finally {
      rmSync(dirs.root, { recursive: true, force: true });
    }
  });

  // A checksum file that lists only the manifest and the SBOMs passes level 1
  // and level 2, and used to pass level 3 too, without a single CycloneDX
  // predicate being checked.
  test(`${runner}: level 3 refuses a checksum file that lists no installer`, () => {
    const dirs = fixture();
    try {
      stageFixture(dirs);
      const sums = path.join(dirs.output, "SHA256SUMS");
      const kept = readFileSync(sums, "utf8")
        .split("\n")
        .filter((line) => /(?:RELEASE_ASSETS\.json|\.cdx\.json)$/.test(line));
      assert.equal(kept.length, 6);
      writeFileSync(sums, `${kept.join("\n")}\n`);
      runVerifyWithFakeGh(dirs, ["--level", "2"], { runner });
      assert.throws(
        () => runVerifyWithFakeGh(dirs, ["--level", "3"], { runner }),
        /level 3 checked no installer/i,
      );
    } finally {
      rmSync(dirs.root, { recursive: true, force: true });
    }
  });

  // Canonical comparison must keep JSON types, array shape and case: each
  // predicate below differs from the downloaded public-ui SBOM in one way that
  // a lossy canonicaliser would erase.
  test(`${runner}: level 3 compares SBOM predicates without losing shape or case`, () => {
    const sbom = {
      bomFormat: "CycloneDX",
      metadata: { component: { name: "public-ui" } },
      dependencies: [
        { ref: "pkg:npm/a@1", dependsOn: ["pkg:npm/b@2"] },
        { ref: "x", dependsOn: [] },
      ],
    };
    const mismatches = {
      "singleton array as scalar": {
        ...sbom,
        dependencies: [{ ...sbom.dependencies[0], dependsOn: "pkg:npm/b@2" }, sbom.dependencies[1]],
      },
      "empty array as null": {
        ...sbom,
        dependencies: [sbom.dependencies[0], { ref: "x", dependsOn: null }],
      },
      "unequal string in array": {
        ...sbom,
        dependencies: [
          { ...sbom.dependencies[0], dependsOn: ["pkg:npm/c@3"] },
          sbom.dependencies[1],
        ],
      },
      "different case": { ...sbom, metadata: { component: { name: "PUBLIC-UI" } } },
    };
    const dirs = fixture();
    try {
      writeFileSync(path.join(dirs.sbom, "public-ui.cdx.json"), `${JSON.stringify(sbom)}\n`);
      stageFixture(dirs);
      // Same document, keys reordered: accepted.
      const reordered = {
        dependencies: sbom.dependencies.map(({ ref, dependsOn }) => ({ dependsOn, ref })),
        metadata: sbom.metadata,
        bomFormat: sbom.bomFormat,
      };
      runVerifyWithFakeGh(dirs, ["--level", "3"], {
        runner,
        predicates: [...RUST_PREDICATES, reordered],
      });
      for (const [why, predicate] of Object.entries(mismatches)) {
        assert.throws(
          () =>
            runVerifyWithFakeGh(dirs, ["--level", "3"], {
              runner,
              predicates: [...RUST_PREDICATES, predicate],
            }),
          /no verified CycloneDX attestation predicate matches \S*public-ui\.cdx\.json/i,
          `${why} must not match the downloaded SBOM`,
        );
      }
    } finally {
      rmSync(dirs.root, { recursive: true, force: true });
    }
  });
}

test("release attestations are pinned to tauri-release.yml on a v* tag", () => {
  const dirs = fixture();
  try {
    stageFixture(dirs);
    const calls = runVerifyWithFakeGh(dirs, ["--level", "2"]);
    assert.ok(calls.length > 0);
    for (const argv of calls) {
      assert.deepEqual(argv.slice(0, 2), ["attestation", "verify"]);
      assert.equal(flagValue(argv, "--repo"), "OlympusLedgerOrg/Olympus");
      assert.ok(argv.includes("--deny-self-hosted-runners"));
      assert.equal(argv.includes("--source-ref"), false);
      const identity = new RegExp(flagValue(argv, "--cert-identity-regex"));
      assert.match(RELEASE_SAN, identity);
      // A preview installer renamed to look like a release, and a
      // workflow_dispatch build of the release workflow, must not verify.
      assert.doesNotMatch(PREVIEW_SAN, identity);
      assert.doesNotMatch(DISPATCH_SAN, identity);
      assert.doesNotMatch(RELEASE_SAN.replace("/Olympus/", "/Olympus-fork/"), identity);
    }
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("--tag pins the exact source ref, and --channel preview pins the preview signer", () => {
  const dirs = fixture();
  try {
    stageFixture(dirs);
    for (const argv of runVerifyWithFakeGh(dirs, ["--level", "2", "--tag", TAG])) {
      assert.equal(flagValue(argv, "--source-ref"), `refs/tags/${TAG}`);
    }
    for (const argv of runVerifyWithFakeGh(dirs, ["--level", "2", "--channel", "preview"])) {
      const identity = new RegExp(flagValue(argv, "--cert-identity-regex"));
      assert.match(PREVIEW_SAN, identity);
      assert.doesNotMatch(RELEASE_SAN, identity);
    }
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("--tag must belong to the channel being verified", () => {
  const dirs = fixture();
  try {
    stageFixture(dirs);
    for (const args of [
      ["--tag", "preview-v1.2.3"],
      ["--channel", "preview", "--tag", TAG],
      ["--channel", "nightly"],
    ]) {
      assert.throws(
        () => runVerifyWithFakeGh(dirs, ["--level", "2", ...args]),
        (error) => error.status === 2,
      );
    }
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("rejects a Rust SBOM relabelled as another target", () => {
  const dirs = fixture();
  try {
    writeFileSync(
      path.join(dirs.sbom, "aarch64-apple-darwin--olympus-desktop.cdx.json"),
      JSON.stringify(targetSbom("x86_64-apple-darwin")),
    );
    assert.throws(() => stageFixture(dirs), /release SBOM target mismatch/);
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("rejects a missing target SBOM and a mislabelled SBOM manifest entry", () => {
  const missing = fixture();
  try {
    rmSync(path.join(missing.sbom, "x86_64-pc-windows-msvc--olympus-desktop.cdx.json"));
    assert.throws(() => stageFixture(missing), /missing or empty release SBOM/);
  } finally {
    rmSync(missing.root, { recursive: true, force: true });
  }

  const dirs = fixture();
  try {
    const manifest = stageFixture(dirs);
    const asset = manifest.assets.find(
      (entry) => entry.kind === "sbom" && entry.target === "aarch64-apple-darwin",
    );
    asset.target = "x86_64-apple-darwin";
    writeFileSync(path.join(dirs.output, "RELEASE_ASSETS.json"), JSON.stringify(manifest));
    assert.throws(
      () => verifyReleaseAssets({ input: dirs.output }),
      /release manifest SBOM target mismatch/,
    );
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("rejects a partial target matrix", () => {
  const dirs = fixture();
  try {
    rmSync(
      path.join(
        dirs.input,
        "olympus-x86_64-unknown-linux-gnu",
        "bundle-output",
        "olympus.AppImage",
      ),
    );
    assert.throws(() => stageFixture(dirs), /exactly one appimage installer/);
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("rejects tampered and stale release assets", () => {
  const dirs = fixture();
  try {
    stageFixture(dirs);
    const installer = path.join(dirs.output, "x86_64-pc-windows-msvc--Olympus-setup.exe");
    writeFileSync(installer, "tampered\n");
    assert.throws(
      () => verifyReleaseAssets({ input: dirs.output, tag: TAG }),
      /size mismatch|digest mismatch/,
    );

    // Restore a fresh fixture, then add an installer left over from an older run.
    rmSync(dirs.root, { recursive: true, force: true });
    const fresh = fixture();
    try {
      stageFixture(fresh);
      writeFileSync(path.join(fresh.output, "old-portable-build.zip"), "stale\n");
      assert.throws(
        () => verifyReleaseAssets({ input: fresh.output, tag: TAG }),
        /stale or unmanifested release asset/,
      );
    } finally {
      rmSync(fresh.root, { recursive: true, force: true });
    }
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("rejects empty installers before publishing", () => {
  const dirs = fixture();
  try {
    writeFileSync(
      path.join(
        dirs.input,
        "olympus-x86_64-pc-windows-msvc",
        "bundle-output",
        "Olympus Ledger.msi",
      ),
      "",
    );
    assert.throws(() => stageFixture(dirs), /release assets must not be empty/);
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("binds the release asset manifest to its tag", () => {
  const dirs = fixture();
  try {
    stageFixture(dirs);
    assert.throws(() => verifyReleaseAssets({ input: dirs.output, tag: "v9.9.9" }), /tag mismatch/);
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

// GitHub rewrites release asset filenames on upload — spaces become periods —
// so a staged name containing a space can never match what `gh release
// download` returns, and both `verify` and every downloader's `sha256sum -c`
// fail on names while the bytes are intact. preview-v0.10.0-rc.3 shipped
// exactly this. Staging must therefore emit GitHub-stable names.
test("stages Tauri's spaced bundle names as the dotted names GitHub will serve", () => {
  const dirs = fixture();
  try {
    const staged = stageFixture(dirs);
    const names = staged.assets.map((asset) => asset.name);
    // The fixture's Windows source file is "Olympus Ledger.msi" (real Tauri
    // bundles carry the space, derived from productName).
    assert.ok(
      names.includes("x86_64-pc-windows-msvc--Olympus.Ledger.msi"),
      `expected the dotted name, got: ${JSON.stringify(names)}`,
    );
    for (const name of names) {
      assert.ok(!name.includes(" "), `staged asset name contains a space: ${name}`);
    }
    // The verifier must accept the whole staged set under the new names.
    verifyReleaseAssets({ input: dirs.output, tag: TAG, commit: COMMIT });
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("rejects asset names GitHub would rewrite beyond the space transform", () => {
  const dirs = fixture();
  try {
    writeFileSync(
      path.join(dirs.input, "olympus-x86_64-pc-windows-msvc", "bundle-output", "Olympus#1.msi"),
      "installer\n",
    );
    assert.throws(
      () => stageFixture(dirs),
      /characters GitHub rewrites on upload/,
      "an unmappable character must fail at stage time, before anything is hashed",
    );
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("verify refuses a pre-fix manifest whose asset names contain spaces", () => {
  const dirs = fixture();
  try {
    stageFixture(dirs);
    const manifestPath = path.join(dirs.output, "RELEASE_ASSETS.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    const victim = manifest.assets.find((asset) => asset.name.endsWith(".msi"));
    victim.name = victim.name.replace(/\./g, " "); // simulate a pre-fix spaced manifest
    writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    assert.throws(
      () => verifyReleaseAssets({ input: dirs.output, tag: TAG, commit: COMMIT }),
      /not GitHub-stable/,
      "a spaced manifest must be named as the cause, not surface as N per-file mismatches",
    );
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

// docs/archive/preview-release-channel.md §4 claims the asset contract needs no
// channel parameter — the tag is opaque data, and preview bundles are unsigned
// but otherwise identical in shape. Assert that rather than assuming it, so the
// claim cannot quietly stop being true.
test("stages and verifies a preview-channel tag with no contract changes", () => {
  const previewTag = "preview-v0.10.0-rc.1";
  const dirs = fixture();
  try {
    const staged = stageReleaseAssets({
      input: dirs.input,
      sbom: dirs.sbom,
      output: dirs.output,
      tag: previewTag,
      commit: COMMIT,
      installerChecksums: path.join(dirs.root, "INSTALLER_SHA256SUMS"),
    });
    assert.equal(staged.releaseTag, previewTag);

    const verified = verifyReleaseAssets({
      input: dirs.output,
      tag: previewTag,
      commit: COMMIT,
    });
    assert.deepEqual(verified, staged);

    // A preview manifest must not verify against a production tag, and vice
    // versa — the same binding that protects the `v*` path protects this one.
    assert.throws(
      () => verifyReleaseAssets({ input: dirs.output, tag: "v0.10.0" }),
      /tag mismatch/,
    );
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});

test("binds the release asset manifest to its source commit", () => {
  const dirs = fixture();
  try {
    stageFixture(dirs);
    assert.throws(
      () =>
        verifyReleaseAssets({
          input: dirs.output,
          tag: TAG,
          commit: "ffffffffffffffffffffffffffffffffffffffff",
        }),
      /commit mismatch/,
    );
  } finally {
    rmSync(dirs.root, { recursive: true, force: true });
  }
});
