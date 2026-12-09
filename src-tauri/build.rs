use std::{env, fs, path::Path};

/// The two ceremony-bound circuits in current production scope.
/// Centralised so placeholder dropping and manifest checks iterate the
/// same list. (`federation_quorum` and `non_existence` were removed by
/// ADR-0045.)
const CIRCUITS: &[&str] = &[
    "document_existence",
    "unified_canonicalization_inclusion_root_sign",
];

const PLACEHOLDER_STUB: &[u8] =
    b"PLACEHOLDER \xE2\x80\x94 replace by running proofs/setup_circuits.sh\n";
const JSON_PLACEHOLDER_STUB: &[u8] =
    b"{\"placeholder\": true, \"note\": \"Replaced by proofs/setup_circuits.sh\"}\n";

/// True if the file at `path` starts with one of the placeholder magic
/// bytes that `ensure_zk_artifact_placeholders` drops. Mirrored from
/// `main.rs::detect_placeholder_artifacts` so build.rs can recognise
/// pre-setup files and skip the manifest check on them.
fn is_placeholder(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PLACEHOLDER") || bytes.starts_with(b"{\"placeholder")
}

/// Ensure every artifact path listed in `tauri.conf.json`'s `bundle.resources`
/// exists at build time. The `.wasm/.r1cs/.ark.zkey` files are gitignored
/// (they're produced by `proofs/setup_circuits.sh`), but Tauri's resource
/// glob refuses to package zero-match patterns and aborts the build script.
///
/// For each missing file we drop a clearly-marked placeholder. At runtime,
/// main.rs scans for the `PLACEHOLDER` magic and refuses to start under
/// `OLYMPUS_ENV=production`; in dev it logs a loud warning and continues.
fn ensure_zk_artifact_placeholders() {
    let proofs_keys = Path::new("../proofs/keys");
    if !proofs_keys.exists() {
        return;
    }
    let manifests_dir = proofs_keys.join("manifests");
    std::fs::create_dir_all(&manifests_dir).unwrap_or_else(|e| {
        panic!(
            "build.rs: failed to create manifests dir at {}: {e}",
            manifests_dir.display()
        )
    });
    for c in CIRCUITS {
        for ext in ["wasm", "r1cs", "ark.zkey"] {
            let path = proofs_keys.join(format!("{c}.{ext}"));
            if !path.exists() {
                std::fs::write(&path, PLACEHOLDER_STUB).unwrap_or_else(|e| {
                    panic!(
                        "build.rs: failed to drop placeholder artifact at {}: {e}",
                        path.display()
                    )
                });
            }
        }
        let vkey_path = proofs_keys
            .join("verification_keys")
            .join(format!("{c}_vkey.json"));
        if !vkey_path.exists() {
            std::fs::write(&vkey_path, JSON_PLACEHOLDER_STUB).unwrap_or_else(|e| {
                panic!(
                    "build.rs: failed to drop placeholder vkey at {}: {e}",
                    vkey_path.display()
                )
            });
        }
        // CEREMONY_INTEGRITY.md #1: manifest file must exist for the
        // `include_str!` in `zk/verify.rs` to resolve at compile time,
        // even on a fresh checkout that hasn't run `setup_circuits.sh`.
        // The placeholder fails `CeremonyManifest::parse` at runtime,
        // surfacing as a clear startup error rather than a missing-file
        // build failure.
        let manifest_path = manifests_dir.join(format!("{c}_manifest.json"));
        if !manifest_path.exists() {
            std::fs::write(&manifest_path, JSON_PLACEHOLDER_STUB).unwrap_or_else(|e| {
                panic!(
                    "build.rs: failed to drop placeholder manifest at {}: {e}",
                    manifest_path.display()
                )
            });
        }
    }
}

/// Audit CEREMONY_INTEGRITY.md #1 (compile-time manifest embed):
/// for each circuit, if a manifest + vkey are both present (i.e. setup
/// has been run), assert `manifest.artifacts.vkey.blake3` equals
/// `blake3(vkey_bytes)`. Panics on mismatch with a clear message naming
/// the file and the expected/computed digests.
///
/// Skipped per-circuit when either file is a placeholder stub — we
/// don't want the build to fail on a fresh checkout that hasn't run
/// `proofs/setup_circuits.sh` yet. The runtime startup gate in main.rs
/// catches that case under `OLYMPUS_ENV=production`.
fn verify_manifest_vkey_blake3() {
    let proofs_keys = Path::new("../proofs/keys");
    let manifests_dir = proofs_keys.join("manifests");
    if !manifests_dir.exists() {
        // No manifests directory at all — operator hasn't generated
        // any. Builder gets the placeholder gate as the only line of
        // defense. This is acceptable on a clean checkout but a real
        // ceremony will populate this directory.
        println!(
            "cargo:warning=proofs/keys/manifests/ missing — \
             no ceremony manifests embedded. Build will succeed but \
             runtime ceremony-integrity checks will be inert. Run \
             `proofs/setup_circuits.sh` to populate."
        );
        return;
    }

    for c in CIRCUITS {
        let manifest_path = manifests_dir.join(format!("{c}_manifest.json"));
        let vkey_path = proofs_keys
            .join("verification_keys")
            .join(format!("{c}_vkey.json"));

        // Always emit rerun-if-changed so cargo recompiles when either
        // file changes (cargo defaults to scanning the package only).
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        println!("cargo:rerun-if-changed={}", vkey_path.display());

        let (Ok(manifest_bytes), Ok(vkey_bytes)) =
            (std::fs::read(&manifest_path), std::fs::read(&vkey_path))
        else {
            continue;
        };
        if is_placeholder(&manifest_bytes) || is_placeholder(&vkey_bytes) {
            continue;
        }

        // Pull `manifest.artifacts.vkey.blake3` out without deserializing
        // the whole struct (build.rs has no access to the `zk::manifest`
        // module — it's part of the crate it's building). Plain
        // `serde_json::Value` is enough; the runtime check uses the
        // strong-typed deserializer.
        let manifest: serde_json::Value = match serde_json::from_slice(&manifest_bytes) {
            Ok(v) => v,
            Err(e) => {
                panic!(
                    "build.rs: manifest at {} is not valid JSON: {e}",
                    manifest_path.display()
                );
            }
        };
        let claimed_circuit = manifest
            .get("circuit")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if claimed_circuit != *c {
            panic!(
                "build.rs: manifest at {} claims circuit `{claimed_circuit}` but is embedded \
                 against `{c}` (audit CEREMONY_INTEGRITY.md — wrong manifest under this circuit's \
                 vkey)",
                manifest_path.display()
            );
        }
        let expected_blake3 = manifest
            .get("artifacts")
            .and_then(|a| a.get("vkey"))
            .and_then(|v| v.get("blake3"))
            .and_then(|h| h.as_str())
            .unwrap_or("");
        if expected_blake3.is_empty() {
            panic!(
                "build.rs: manifest at {} missing artifacts.vkey.blake3 field",
                manifest_path.display()
            );
        }
        // LF-normalize the vkey bytes before hashing. git stores text
        // with LF and Windows checkouts re-convert to CRLF on the
        // working tree — without this, the manifest blake3 computed on
        // Windows would not match CI's Linux checkout for the same
        // logical content. Stripping `\r` is equivalent to `\r\n -> \n`
        // because JSON cannot contain a bare `\r` elsewhere. The
        // matching normalization lives in
        // `src-tauri/src/bin/generate_manifest.rs::normalize_text`.
        let vkey_lf: Vec<u8> = vkey_bytes.iter().copied().filter(|&b| b != b'\r').collect();
        let computed_blake3 = blake3::hash(&vkey_lf).to_hex().to_string();
        if expected_blake3 != computed_blake3 {
            panic!(
                "build.rs: vkey/manifest mismatch for circuit `{c}` (audit \
                 CEREMONY_INTEGRITY.md #1)\n  vkey:     {}\n  manifest: {}\n  \
                 expected blake3: {expected_blake3}\n  computed blake3: {computed_blake3}\n\n\
                 Either:\n  - the vkey was regenerated and the manifest wasn't (rerun \
                 `cargo run --release --bin generate_manifest`), or\n  - the manifest was \
                 modified without re-running the ceremony.",
                vkey_path.display(),
                manifest_path.display()
            );
        }
        // No success output on purpose: cargo replays build-script stderr from
        // cache, so a `cargo:warning=` here printed on every build forever.
        // Silence means the digest matched; every failure path above panics.
    }
}

/// Stamp the build-time release channel into the binary
/// (docs/archive/preview-release-channel.md §D2).
///
/// `OLYMPUS_RELEASE_CHANNEL` selects which channel this binary reports and,
/// for `preview`, flips the *default* interpretation of an absent `OLYMPUS_ENV`
/// from production to development — see `src/env.rs::is_production_on`. That
/// is the whole reason this stamp exists: a downloaded preview installer is
/// run by people who will never set an environment variable, and the
/// fail-closed default would otherwise `exit(2)` before the server binds.
///
/// Unset — every ordinary developer build, every CI job, and every `v*` tag
/// build — means `stable`, which keeps the historical fail-closed default
/// exactly as it was. A channel is deliberately *not* a cargo feature: features
/// are additive and get swept up by `--all-features`, and a boolean cannot
/// carry the preview tag this also stamps.
///
/// `OLYMPUS_PREVIEW_TAG` records which preview this is (e.g.
/// `preview-v0.10.0-rc.1`) so a downloaded build can identify itself long after
/// the user has forgotten where it came from. It is rejected on `stable`,
/// where it would be meaningless.
fn stamp_release_channel() {
    println!("cargo:rerun-if-env-changed=OLYMPUS_RELEASE_CHANNEL");
    println!("cargo:rerun-if-env-changed=OLYMPUS_PREVIEW_TAG");

    let raw_channel = env::var("OLYMPUS_RELEASE_CHANNEL").unwrap_or_default();
    let channel = match raw_channel.trim() {
        "" => "stable",
        other => other,
    };
    if !matches!(channel, "stable" | "preview") {
        panic!(
            "build.rs: OLYMPUS_RELEASE_CHANNEL must be `stable` or `preview` (or unset, \
             meaning `stable`), got {channel:?}"
        );
    }

    let raw_tag = env::var("OLYMPUS_PREVIEW_TAG").unwrap_or_default();
    let preview_tag = raw_tag.trim();
    if !preview_tag.is_empty() {
        if channel != "preview" {
            panic!(
                "build.rs: OLYMPUS_PREVIEW_TAG={preview_tag:?} is set but \
                 OLYMPUS_RELEASE_CHANNEL is `{channel}`; a preview tag is only meaningful \
                 on the preview channel"
            );
        }
        // This string is surfaced verbatim in `/health` JSON and in the app's
        // header chip. Keep it to characters that cannot confuse either.
        if preview_tag.len() > 64
            || !preview_tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            panic!(
                "build.rs: OLYMPUS_PREVIEW_TAG must be at most 64 characters of \
                 [A-Za-z0-9._-], got {preview_tag:?}"
            );
        }
    }

    println!("cargo:rustc-env=OLYMPUS_RELEASE_CHANNEL={channel}");
    println!("cargo:rustc-env=OLYMPUS_PREVIEW_TAG={preview_tag}");
}

/// Run Tauri's build helper without its workspace-global MSVC library search
/// path, then apply the same static CRT policy with a package-local `/LIBPATH`.
///
/// Tauri's `static_vcruntime` helper writes a COFF object named `msvcrt.lib`
/// into `OUT_DIR` and publishes that directory through
/// `cargo:rustc-link-search`. Cargo propagates native search paths from build
/// scripts to every rustdoc invocation in a workspace command. Unrelated
/// doctests then resolve `/defaultlib:msvcrt` to Tauri's intentionally empty
/// object but do not inherit Tauri's package-local `/DEFAULTLIB:libcmt`
/// arguments, leaving the entire CRT unresolved on Windows.
///
/// `/LIBPATH` is interpreted by MSVC's linker exactly like the native search
/// path, but `cargo:rustc-link-arg` scopes it to this package's link targets.
/// This keeps the desktop binary's static CRT behaviour without contaminating
/// sibling workspace crates.
fn build_tauri() {
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        tauri_build::build();
        return;
    }

    let attributes = tauri_build::Attributes::new()
        .windows_attributes(tauri_build::WindowsAttributes::new().static_vc_runtime(false));
    tauri_build::try_build(attributes)
        .unwrap_or_else(|error| panic!("tauri-build failed: {error:#}"));

    configure_scoped_static_vcruntime();
}

/// Olympus-local equivalent of the pinned Tauri fork's static-vcruntime
/// helper. Keep the linker policy in sync with
/// `tauri-build/src/static_vcruntime.rs` while the upstream helper exports a
/// workspace-global native search path.
fn configure_scoped_static_vcruntime() {
    if let Some(machine) = empty_msvcrt_machine() {
        let out_dir = env::var("OUT_DIR").expect("Cargo must set OUT_DIR for build scripts");
        write_empty_msvcrt_override(Path::new(&out_dir), machine);
        println!("cargo:rustc-link-arg=/LIBPATH:{out_dir}");
    }

    for library in [
        "libvcruntimed.lib",
        "vcruntime.lib",
        "vcruntimed.lib",
        "libcmtd.lib",
        "msvcrt.lib",
        "msvcrtd.lib",
        "libucrt.lib",
        "libucrtd.lib",
    ] {
        println!("cargo:rustc-link-arg=/NODEFAULTLIB:{library}");
    }
    for library in ["libcmt.lib", "libvcruntime.lib", "ucrt.lib"] {
        println!("cargo:rustc-link-arg=/DEFAULTLIB:{library}");
    }
}

fn empty_msvcrt_machine() -> Option<&'static [u8]> {
    // Match the pinned Tauri helper exactly. It does not synthesize an ARM64
    // object, and Olympus currently publishes Windows installers for x86_64.
    match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => Some(&[0x64, 0x86]),
        Ok("x86") => Some(&[0x4c, 0x01]),
        _ => None,
    }
}

fn write_empty_msvcrt_override(out_dir: &Path, machine: &[u8]) {
    // This is Tauri's intentionally empty COFF object. It shadows Rust's
    // hard-coded dynamic CRT import while the linker arguments above select
    // the static CRT libraries. The first two bytes are the target machine.
    const EMPTY_COFF_BODY: &[u8] = &[
        1, 0, 94, 3, 96, 98, 60, 0, 0, 0, 1, 0, 0, 0, 0, 0, 132, 1, 46, 100, 114, 101, 99, 116,
        118, 101, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 10, 16, 0, 46, 100, 114, 101, 99, 116, 118, 101, 0, 0, 0, 0, 1, 0, 0, 0, 3, 0, 4, 0,
        0, 0,
    ];

    let path = out_dir.join("msvcrt.lib");
    let mut object = Vec::with_capacity(machine.len() + EMPTY_COFF_BODY.len());
    object.extend_from_slice(machine);
    object.extend_from_slice(EMPTY_COFF_BODY);
    fs::write(&path, object)
        .unwrap_or_else(|error| panic!("failed to write {}: {error}", path.display()));
}

fn main() {
    stamp_release_channel();
    ensure_zk_artifact_placeholders();
    verify_manifest_vkey_blake3();
    build_tauri()
}
