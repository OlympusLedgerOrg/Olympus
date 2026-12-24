# Release provenance

Olympus release builds publish layered verification evidence:

- Every platform installer, with target-prefixed names that cannot collide.
- `RELEASE_ASSETS.json`, which binds the release tag and source commit to the
  exact installer and SBOM names, sizes, and SHA-256 digests.
- `SHA256SUMS` for local artifact integrity checks.
- GitHub artifact attestations for build provenance.
- CycloneDX SBOMs for the Rust desktop app and public UI.
- GitHub SBOM attestations binding those SBOMs to the release artifact set.
- An optional Olympus release-manifest commitment when `OLYMPUS_API_URL` is
  configured for the release workflow.

Release manifest format `olympus-release-assets/v2` contains one
`<target>--olympus-desktop.cdx.json` for each of the four release targets and
one shared `public-ui.cdx.json`. The Rust inventories cover each target's
default-feature Cargo dependency graph; the frontend inventory covers the
pnpm lockfile graph. All five documents are schema-validated before staging.
The stage and Level 3 verifiers require the Rust SBOM's recorded target triple
to match its filename and bind each installer to its own target's SBOM and
the shared frontend SBOM. Platform system libraries, actual linked or bundled
native files and redistribution obligations still need inspection.

Historical v1 release manifests with the shared Rust SBOM retain their
original verification path.

`RELEASE_ASSETS.json` and `SHA256SUMS` establish consistency between the files
and metadata in a downloaded release set. If an attacker replaces both files
together, those checks alone do not establish where the artifacts originated.
Authenticity therefore depends on an independently trusted GitHub attestation
or another trusted release channel. This is the release-artifact form of the
[threat model's key and trust-channel boundary](../threat-model.md#what-olympus-does-not-protect-against).

The release workflow refuses an empty or partial platform matrix. Tag builds
create or reuse a draft GitHub Release without replacing prior assets. A retry
accepts an existing asset name only when its checksum matches the new file;
missing, conflicting, or extra assets fail closed. The workflow then verifies
the exact downloaded set, produces attestations, and publishes only after every
check passes. Publishing triggers the Olympus anchoring workflow, which accepts
only the exact files named by `RELEASE_ASSETS.json`; missing, modified, extra,
or stale assets fail before a ledger manifest can be built.

## Signing configuration

Tagged Windows builds require real Authenticode credentials and fail closed if
any value is missing:

- `WINDOWS_CERTIFICATE_BASE64` secret: base64-encoded PFX containing exactly
  one private-key code-signing certificate.
- `WINDOWS_CERTIFICATE_PASSWORD` secret: password for that PFX.
- `WINDOWS_TIMESTAMP_URL` repository variable: absolute HTTPS timestamp-server
  URL.

CI imports the certificate into the runner's current-user certificate store,
configures Tauri with its thumbprint, and verifies the application, MSI, and
NSIS signatures and timestamps before upload. Tauri's
`TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` settings
are updater-signing values only; this workflow does not use them and they do not
produce Windows Authenticode signatures. This workflow makes no EV claim:
operators using a hardware-backed EV or modern OV service must configure
Tauri's custom `signCommand` for that provider and retain the same post-build
signature and timestamp checks.

Tagged macOS builds fail closed the same way. Both macOS legs refuse to build
unless every Apple credential is set, and the workflow verifies what it
uploads before the artifacts leave the runner:

- `APPLE_CERTIFICATE` secret: base64-encoded Developer ID Application
  certificate (`.p12`), with `APPLE_CERTIFICATE_PASSWORD`.
- `APPLE_ID` and `APPLE_PASSWORD` secrets: the Apple ID and app-specific
  password used for notarization.
- `APPLE_TEAM_ID` secret: the 10-character team identifier the signature must
  carry.

`scripts/verify-macos-signing.sh` extracts the app from the updater
`.app.tar.gz` and mounts the `.dmg`, then requires each app to pass
`codesign --verify --deep --strict`, to be signed by a Developer ID
Application certificate whose `TeamIdentifier` is `APPLE_TEAM_ID`, to use the
hardened runtime, to be assessed by Gatekeeper as `Notarized Developer ID`,
and to pass `xcrun stapler validate`. Builds that are not on a release tag stay
unsigned, as before.

Verify downloaded release assets locally:

```bash
scripts/verify-release.sh --dir <downloaded-assets> --level 1
```

On Windows:

```powershell
pwsh scripts/verify-release.ps1 -Dir <downloaded-assets> -Level 1
```

Levels are cumulative:

- Level 1 verifies `SHA256SUMS` and works offline.
- Level 2 also verifies GitHub artifact attestations with `gh`.
- Level 3 also requires the CycloneDX SBOMs for the manifest's format, verifies their provenance as
  attestation subjects, and verifies each installer's CycloneDX SBOM
  attestations with predicates matching the downloaded SBOM documents. It
  fails if the checksum file lists no installer, rather than reporting success
  with nothing checked.
- Level 4 also runs the deployment-specific Olympus commitment check named by
  `OLYMPUS_RELEASE_PROOF_CMD`.

Levels 2 and 3 pin each attestation to its signer, not only to the
repository. `gh attestation verify --repo` alone accepts any workflow in the
repository on any ref, so a preview installer (signed by `tauri-preview.yml`)
or a `workflow_dispatch` build of `tauri-release.yml` (signed on a branch)
would verify as a release once renamed. The scripts instead require the
signing certificate's identity to be
`https://github.com/<repo>/.github/workflows/tauri-release.yml@refs/tags/v…`,
refuse attestations from self-hosted runners, and, with `--tag <tag>`
(`-Tag` on Windows), also require the attestation's source ref to be exactly
`refs/tags/<tag>`:

```bash
scripts/verify-release.sh --dir <downloaded-assets> --level 3 --tag v0.10.0
```

Preview downloads use `--channel preview` (`-Channel preview`), which pins
`tauri-preview.yml` on a `preview-v*` tag or, for a preview published from a
manual dispatch, the branch it was dispatched from. The equivalent single
command for a release installer is:

```bash
gh attestation verify <installer> --repo OlympusLedgerOrg/Olympus \
  --cert-identity-regex '^https://github\.com/OlympusLedgerOrg/Olympus/\.github/workflows/tauri-release\.yml@refs/tags/v[^/@]+$' \
  --deny-self-hosted-runners
```

Level 4 is intentionally deployment-specific because Olympus nodes may use
different public API URLs, authentication policies, and release-manifest
publication conventions.
