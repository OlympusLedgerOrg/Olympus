# Olympus Ledger — PREVIEW BUILD. NOT FOR PRODUCTION USE.

Olympus no longer uses Groth16 or any trusted setup (ADR-0045), and this build
carries no ZK artifacts. It does not include the RISC Zero prover, so
`/zk/prove` returns 503; receipts produced elsewhere still verify.

Do not use this to record evidence you intend to rely on. Databases created by a
preview build are disposable and will not carry across to v1.

- Channel: `preview` · Tag: `__TAG__` · Commit: `__SHA__`
- Code signing: **none** on Windows and macOS (see below)
- This build refuses to start under `OLYMPUS_ENV=production` — by design.

It installs as **Olympus Ledger Preview** with its own data directory, so it
will not collide with a production build you install later. Nothing carries
across between the two.

## Install

### Windows

Download the `.msi` (or the `.exe` NSIS installer). SmartScreen will warn that
the publisher is unknown, because these binaries are unsigned.
Click **More info** → **Run anyway**.

### macOS

Download the `.dmg` for your architecture — `aarch64` for Apple Silicon,
`x86_64` for Intel. Gatekeeper will refuse it as "damaged" or from an
unidentified developer, because these binaries are neither signed nor notarized.

Clear the quarantine attribute after dragging it to Applications:

```bash
xattr -cr "/Applications/Olympus Ledger Preview.app"
```

Then right-click the app → **Open** → **Open** in the dialog. A plain
double-click will not offer the override. Both steps are needed: clearing
quarantine handles the "damaged" message, the right-click handles the
unidentified-developer block.

### Linux

Download the `.deb`, `.rpm`, or `.AppImage`. The AppImage needs the executable
bit set:

```bash
chmod +x x86_64-unknown-linux-gnu--Olympus*.AppImage
```

## Verify what you downloaded

Checksums plus GitHub build-provenance and SBOM attestations are attached to
this release.

```bash
sha256sum -c SHA256SUMS
```

```bash
gh attestation verify <installer> --repo OlympusLedgerOrg/Olympus \
  --signer-workflow OlympusLedgerOrg/Olympus/.github/workflows/tauri-preview.yml
```

Pinning the signer workflow is what marks this build as a preview: a release
installer is signed by `tauri-release.yml` instead, and `--repo` alone accepts
either.

`scripts/verify-release.sh --channel preview --level 3` runs the layered check
(checksums → provenance attestation → SBOM attestation) with that pin.

## Reporting

Preview-build issues are welcome:
<https://github.com/OlympusLedgerOrg/Olympus/issues>
