//! Shared fixtures + adversarial mutation helpers for the ZK dynamic test
//! suite (`zk_soundness*.rs`), and the artifact resolution every real-proof
//! test (`zk_prove_*.rs` too) uses, including the
//! `OLYMPUS_REQUIRE_ZK_ARTIFACTS` skip-or-fail switch.
//!
//! This module lives in a *subdirectory* of `tests/`, so Cargo does NOT treat
//! it as its own integration-test binary — it is only compiled when a sibling
//! test file pulls it in with `mod zk_fixtures;`. Every consumer is gated on
//! the `prover` + `zk-test-utils` features (it builds proofs via the
//! in-process prover), so the whole module is feature-gated to keep the lean
//! non-prover test job from trying to compile the prover-only paths.
#![cfg(all(feature = "prover", feature = "zk-test-utils"))]
#![allow(dead_code)] // each consumer uses a subset of the builders.

use std::path::PathBuf;

use ark_bn254::{Bn254, Fr};
use ark_ff::Zero;

use olympus_tauri_lib::zk::poseidon::{compute_merkle_root, domain_node, hash_n, NODE_DOMAIN};
use olympus_tauri_lib::zk::verify::CircuitVerifier;
use olympus_tauri_lib::zk::witness::{ExistenceWitness, NonExistenceWitness, UnifiedWitness};

/// `proofs/build/` — where `setup_circuits.sh` stages the compiled artifacts.
pub fn build_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("proofs")
        .join("build")
}

// ── Artifact resolution and the skip-or-require switch ─────────────────────
//
// Real-proof tests need ceremony artifacts that are not checked in, so by
// default a missing artifact *skips* the test (prints `[skip] ...` and
// returns). A skip is a pass, and nextest's `ci` profile hides passing
// output, so in CI a green run could not show that any real proof ran.
// Setting `OLYMPUS_REQUIRE_ZK_ARTIFACTS=1` turns every skip into a panic that
// names the missing path. CI sets it on the jobs that restore the artifacts;
// local runs leave it unset and keep skipping.

/// Env var that turns a missing-artifact skip into a test failure.
pub const REQUIRE_ARTIFACTS_ENV: &str = "OLYMPUS_REQUIRE_ZK_ARTIFACTS";

/// Whether `OLYMPUS_REQUIRE_ZK_ARTIFACTS` demands real artifacts.
///
/// Unset, empty or `0` means skip; `1` means require. Any other value panics
/// rather than guessing, so a typo such as `true` cannot silently skip.
pub fn artifacts_required() -> bool {
    match std::env::var(REQUIRE_ARTIFACTS_ENV) {
        Err(std::env::VarError::NotPresent) => false,
        Ok(v) if v.is_empty() || v == "0" => false,
        Ok(v) if v == "1" => true,
        Ok(v) => panic!("{REQUIRE_ARTIFACTS_ENV} must be unset, 0 or 1, got {v:?}"),
        Err(e) => panic!("{REQUIRE_ARTIFACTS_ENV} is not valid UTF-8: {e}"),
    }
}

/// The skip path every real-proof test takes: panic with `reason` when
/// artifacts are required, otherwise print `[skip] reason` so the caller can
/// return.
pub fn skip_or_fail(reason: &str) {
    if artifacts_required() {
        panic!("{REQUIRE_ARTIFACTS_ENV}=1 but {reason}");
    }
    eprintln!("[skip] {reason}");
}

/// `file` if it exists, else take the skip path naming it. `what` says what
/// the file is, for the message.
pub fn require_file(what: &str, file: PathBuf) -> Option<PathBuf> {
    if file.is_file() {
        return Some(file);
    }
    skip_or_fail(&format!(
        "{what} missing: {} — run `bash proofs/setup_circuits.sh`",
        file.display()
    ));
    None
}

/// The `(wasm, r1cs, ark_zkey)` paths for `stem`, whether or not they exist.
/// The witness-generator `.wasm` lives under `<stem>_js/`.
pub fn artifact_paths(stem: &str) -> (PathBuf, PathBuf, PathBuf) {
    let build = build_dir();
    let wasm = build
        .join(format!("{stem}_js"))
        .join(format!("{stem}.wasm"));
    let r1cs = build.join(format!("{stem}.r1cs"));
    let ark_zkey = build.join(format!("{stem}_final.ark.zkey"));
    (wasm, r1cs, ark_zkey)
}

/// Resolve `(wasm, r1cs, ark_zkey)` for `stem`. When any is missing, takes
/// the skip path (see [`skip_or_fail`]) naming every missing file and
/// returns `None`.
pub fn artifacts(stem: &str) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let (wasm, r1cs, ark_zkey) = artifact_paths(stem);
    let missing: Vec<String> = [&wasm, &r1cs, &ark_zkey]
        .into_iter()
        .filter(|p| !p.is_file())
        .map(|p| p.display().to_string())
        .collect();
    if missing.is_empty() {
        return Some((wasm, r1cs, ark_zkey));
    }
    skip_or_fail(&format!(
        "{stem} artifacts missing: {} — run `bash proofs/setup_circuits.sh`",
        missing.join(", ")
    ));
    None
}

// ── Adversarial mutation battery ────────────────────────────────────────────
//
// A correct Groth16 verifier binds the proof to *every* public input. These
// helpers encode that as executable soundness checks: take a proof that
// genuinely verifies, then prove that the verifier rejects every single-field
// perturbation of the public-signal vector and a structurally tampered proof.

/// Sanity: the unmodified `(proof, signals)` pair MUST verify, else the
/// negative assertions below would be vacuous.
pub fn assert_baseline_verifies(
    verifier: &CircuitVerifier,
    proof: &ark_groth16::Proof<Bn254>,
    signals: &[Fr],
) {
    let ok = verifier
        .verify_proof(proof, signals)
        .expect("baseline verify call");
    assert!(ok, "baseline proof must verify before mutation testing");
}

/// Flip each public signal independently (+1 mod r) and assert the verifier
/// rejects every one. Groth16 binds all public inputs, so a single-field
/// change must break the pairing check (`Ok(false)`).
pub fn assert_every_signal_flip_rejected(
    verifier: &CircuitVerifier,
    proof: &ark_groth16::Proof<Bn254>,
    signals: &[Fr],
) {
    assert!(
        !signals.is_empty(),
        "circuit must expose at least one public signal"
    );
    for i in 0..signals.len() {
        let mut tampered = signals.to_vec();
        tampered[i] += Fr::from(1u64);
        let r = verifier.verify_proof(proof, &tampered);
        assert!(
            matches!(r, Ok(false)),
            "flipping public signal #{i} must be rejected, got {r:?}"
        );
    }
}

/// Negate the `A` component of the proof and assert the verifier rejects it —
/// a structurally well-formed but forged proof must not verify against the
/// honest public inputs.
pub fn assert_tampered_proof_rejected(
    verifier: &CircuitVerifier,
    proof: &ark_groth16::Proof<Bn254>,
    signals: &[Fr],
) {
    let mut forged = proof.clone();
    // `G1Affine` implements `Neg` directly (negates y); a well-formed but
    // forged `A` must not verify against the honest public inputs.
    forged.a = -forged.a;
    let r = verifier.verify_proof(&forged, signals);
    assert!(
        matches!(r, Ok(false)),
        "proof with a negated `A` component must be rejected, got {r:?}"
    );
}

/// A *truncated* public-signal vector (one input dropped) must never verify:
/// the missing input changes the prepared-input commitment, so the pairing
/// check fails (`Ok(false)`).
///
/// Note we deliberately do NOT assert anything about a *longer*-than-expected
/// vector. ark-groth16's `prepare_inputs` `zip`s the supplied inputs against
/// `gamma_abc_g1.iter().skip(1)`, so it silently ignores surplus *trailing*
/// inputs — an over-length vector whose prefix matches still verifies. That is
/// an arkworks implementation detail, not a soundness gap: every Olympus verify
/// path builds the exact-arity signal vector from the circuit definition, so
/// arity is fixed by construction and never attacker-controlled.
pub fn assert_truncated_signals_rejected(
    verifier: &CircuitVerifier,
    proof: &ark_groth16::Proof<Bn254>,
    signals: &[Fr],
) {
    let mut short = signals.to_vec();
    short.pop();
    let r = verifier.verify_proof(proof, &short);
    assert!(
        !matches!(r, Ok(true)),
        "a truncated public-signal vector ({} of {}) must not verify, got {r:?}",
        short.len(),
        signals.len()
    );
}

/// Run the full battery against a verified `(proof, signals)` pair.
pub fn run_full_battery(
    verifier: &CircuitVerifier,
    proof: &ark_groth16::Proof<Bn254>,
    signals: &[Fr],
) {
    assert_baseline_verifies(verifier, proof, signals);
    assert_every_signal_flip_rejected(verifier, proof, signals);
    assert_tampered_proof_rejected(verifier, proof, signals);
    assert_truncated_signals_rejected(verifier, proof, signals);
}

// ── Per-circuit valid-witness builders ──────────────────────────────────────

const EXISTENCE_DEPTH: usize = 20;
const SMT_DEPTH: usize = 256;

/// Empty-subtree hash chain for a sparse depth-`depth` tree (NODE_DOMAIN).
/// `zeros[0] = 0` (empty-leaf sentinel); `zeros[d] = Node(zeros[d-1], zeros[d-1])`.
fn empty_subtree_hashes(depth: usize) -> Vec<Fr> {
    let mut zeros = vec![Fr::zero(); depth + 1];
    for d in 0..depth {
        zeros[d + 1] = domain_node(NODE_DOMAIN, zeros[d], zeros[d]).expect("domain_node");
    }
    zeros
}

/// A single-leaf `document_existence` witness mirroring
/// `snapshot.rs::build_snapshot_path` (see `tests/zk_prove_existence.rs`).
pub fn existence_witness(leaf: Fr, leaf_index: u64, tree_size: u64) -> ExistenceWitness {
    let zeros = empty_subtree_hashes(EXISTENCE_DEPTH);
    let path_elements: Vec<Fr> = (0..EXISTENCE_DEPTH).map(|d| zeros[d]).collect();
    let path_indices: Vec<u8> = (0..EXISTENCE_DEPTH)
        .map(|i| ((leaf_index >> i) & 1) as u8)
        .collect();
    let root = compute_merkle_root(leaf, &path_elements, &path_indices, NODE_DOMAIN).expect("root");
    ExistenceWitness::new(
        root,
        leaf_index,
        tree_size,
        leaf,
        path_elements,
        path_indices,
    )
    .expect("existence witness")
}

/// A `non_existence` witness over an all-empty SMT (the key's leaf is the
/// empty sentinel). Mirrors `tests/zk_prove_non_existence.rs`.
pub fn non_existence_witness(key: [u8; 32]) -> NonExistenceWitness {
    let path_elements: Vec<Fr> = vec![Fr::zero(); SMT_DEPTH];
    // Derive indices exactly as the witness/circuit does, to compute the root.
    let mut idx = vec![0u8; SMT_DEPTH];
    for (b_idx, &byte) in key.iter().enumerate() {
        for bit_i in 0..8usize {
            let bit = (byte >> (7 - bit_i)) & 1;
            idx[255 - (b_idx * 8 + bit_i)] = bit;
        }
    }
    let root = compute_merkle_root(Fr::zero(), &path_elements, &idx, NODE_DOMAIN).expect("root");
    NonExistenceWitness::new(root, key, path_elements).expect("non_existence witness")
}

/// A valid `unified_canonicalization_inclusion_root_sign` witness, leaf at
/// index 0 of both the depth-20 Merkle tree and depth-256 ledger SMT. Mirrors
/// `tests/zk_prove_unified.rs`.
pub fn unified_witness() -> UnifiedWitness {
    use olympus_tauri_lib::zk::witness::unified::{MAX_SECTIONS, MERKLE_DEPTH, SMT_DEPTH as U_SMT};

    let zeros = empty_subtree_hashes(U_SMT);

    let section_count: u64 = 2;
    let section_lengths: Vec<u64> = {
        let mut v = vec![0u64; MAX_SECTIONS];
        v[0] = 42;
        v[1] = 87;
        v
    };
    let document_sections: Vec<Fr> = (0..MAX_SECTIONS as u64)
        .map(|i| Fr::from(i * 0x1000))
        .collect();
    let section_hashes: Vec<Fr> = document_sections
        .iter()
        .map(|s| hash_n(&[*s]).expect("section hash"))
        .collect();

    // canonicalHash: acc = sectionCount; then domain-3 chain over (len, hash).
    let mut acc = Fr::from(section_count);
    for i in 0..MAX_SECTIONS {
        acc = domain_node(3, acc, Fr::from(section_lengths[i])).expect("canon len");
        acc = domain_node(3, acc, section_hashes[i]).expect("canon hash");
    }
    let canonical_hash = acc;

    let merkle_path: Vec<Fr> = (0..MERKLE_DEPTH).map(|i| zeros[i]).collect();
    let merkle_indices = vec![0u8; MERKLE_DEPTH];
    let merkle_root =
        compute_merkle_root(canonical_hash, &merkle_path, &merkle_indices, NODE_DOMAIN)
            .expect("merkle root");
    let leaf_index = 0u64;
    let tree_size = 1u64;

    let ledger_path: Vec<Fr> = (0..U_SMT).map(|i| zeros[i]).collect();
    let ledger_key = [0u8; 32];
    let ledger_indices = vec![0u8; U_SMT];
    let ledger_root = compute_merkle_root(merkle_root, &ledger_path, &ledger_indices, NODE_DOMAIN)
        .expect("ledger root");

    UnifiedWitness::new(
        canonical_hash,
        merkle_root,
        ledger_root,
        tree_size,
        document_sections,
        section_count,
        section_lengths,
        section_hashes,
        merkle_path,
        merkle_indices,
        leaf_index,
        ledger_path,
        ledger_key,
    )
    .expect("unified witness")
}

/// Resolve the unified circuit's vkey path (it is ceremony-produced and not
/// part of the embedded `unified_verifier()` unless a real ceremony has run).
/// When the file is absent, unreadable or still a placeholder, takes the skip
/// path (see [`skip_or_fail`]) naming it and returns `None`.
pub fn unified_vkey_path() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("proofs")
        .join("keys")
        .join("verification_keys")
        .join("unified_canonicalization_inclusion_root_sign_vkey.json");
    let problem = match std::fs::read_to_string(&p) {
        Ok(s) if s.contains("\"placeholder\"") => {
            "unified vkey is a placeholder — run a trusted setup first"
        }
        Ok(_) => return Some(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            "unified vkey missing — run `bash proofs/setup_circuits.sh`"
        }
        Err(_) => "unified vkey unreadable",
    };
    skip_or_fail(&format!("{problem}: {}", p.display()));
    None
}
