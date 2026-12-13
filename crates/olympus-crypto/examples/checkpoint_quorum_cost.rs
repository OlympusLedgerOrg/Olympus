// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Checkpoint-quorum caps-core cost measurement (checkpoint-quorum
//! package PR-1, plan §8; budgets T1–T6 adopted 2026-12-12).
//!
//! Measures Rust verification slope at K=2/5/16 approvals, early exit at
//! threshold 2 with 16 approvals presented, and pre-verify rejection of
//! K=100 approvals for a 3-member roster (T5). Signing the 16 approvals is
//! outside the timed spans. Wire size is the hex-JSON approval set alone:
//! each approval is a 64-hex key ID plus a 59,584-hex signature.
//!
//! Run: `cargo run --release -p olympus-crypto --features snapshot-tree,slh-dsa --example checkpoint_quorum_cost`

use std::time::{Duration, Instant};

use olympus_crypto::checkpoint_pq::{checkpoint_pq_key_id, CheckpointPqSignature};
use olympus_crypto::checkpoint_quorum::{
    count_checkpoint_quorum_v3_approvals_unanchored, sign_checkpoint_quorum_v3,
    CheckpointPqPublicKey,
};
use olympus_crypto::checkpoint_v6::CheckpointV6;
use olympus_crypto::signature_envelope::SlhDsaSigningKey;

fn key(seed: u8) -> SlhDsaSigningKey {
    SlhDsaSigningKey::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
}

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort();
    values[values.len() / 2]
}

fn main() {
    let checkpoint = CheckpointV6 {
        shard_id: "files".to_owned(),
        snapshot_root: [1; 32],
        size: 5,
        signed_at_unix: 1_765_000_000,
        prior_root: [2; 32],
        blake3_smt_root: [3; 32],
    };
    let keys: Vec<SlhDsaSigningKey> = (0u8..16).map(|i| key(11 + i * 10)).collect();
    let roster: Vec<CheckpointPqPublicKey> = keys
        .iter()
        .map(|k| k.public_key_bytes().try_into().unwrap())
        .collect();
    let origin = checkpoint_pq_key_id(&roster[0]);
    let approvals: Vec<CheckpointPqSignature> = keys
        .iter()
        .map(|k| sign_checkpoint_quorum_v3(k, &checkpoint, &origin, 16, &roster, &[7; 32]).unwrap())
        .collect();

    for k in [2usize, 5, 16] {
        // Threshold stays 16 (approvals bind it) so every presented approval
        // is attempted; the roster is the full 16, so this is the verify
        // slope at the cap.
        let subset = &approvals[..k];
        let mut times = Vec::new();
        for _ in 0..20 {
            let t = Instant::now();
            let outcome = count_checkpoint_quorum_v3_approvals_unanchored(
                &checkpoint,
                &origin,
                16,
                &roster,
                subset,
            )
            .unwrap();
            times.push(t.elapsed());
            assert_eq!(outcome.valid_approvals, k);
            assert_eq!(outcome.not_checked, 0);
        }
        println!(
            "verify k={k:>2} median={:>9.3?} per_approval={:>9.3?}",
            median(times.clone()),
            median(times) / k as u32
        );
    }

    // Early exit: threshold 2, all 16 approvals presented, origin first.
    // Approvals bind the threshold, so the first two are signed at 2; the
    // remaining 14 are never examined.
    let mut early: Vec<CheckpointPqSignature> = keys[..2]
        .iter()
        .map(|k| sign_checkpoint_quorum_v3(k, &checkpoint, &origin, 2, &roster, &[7; 32]).unwrap())
        .collect();
    early.extend(approvals[2..].iter().cloned());
    let mut times = Vec::new();
    for _ in 0..20 {
        let t = Instant::now();
        let outcome = count_checkpoint_quorum_v3_approvals_unanchored(
            &checkpoint,
            &origin,
            2,
            &roster,
            &early,
        )
        .unwrap();
        times.push(t.elapsed());
        assert_eq!(outcome.valid_approvals, 2);
        assert_eq!(outcome.not_checked, 14);
    }
    println!(
        "verify early_exit threshold=2 k=16 median={:>9.3?}",
        median(times)
    );

    // T5 adversarial: K=100 invalid approvals for a 3-member roster is
    // refused before any signature is checked.
    let small_roster = &roster[..3];
    let flood: Vec<CheckpointPqSignature> = (0..100).map(|_| approvals[0].clone()).collect();
    let mut times = Vec::new();
    for _ in 0..100 {
        let t = Instant::now();
        let result = count_checkpoint_quorum_v3_approvals_unanchored(
            &checkpoint,
            &origin,
            2,
            small_roster,
            &flood,
        );
        times.push(t.elapsed());
        assert_eq!(result.unwrap_err().code(), "too_many_approvals");
    }
    println!("reject k=100 roster=3 median={:>9.3?}", median(times));

    let wire_per_approval = 64 + 59_584 + 32; // key ID, signature, JSON framing
    println!(
        "wire approvals_only k=16 bytes={} (per approval {wire_per_approval})",
        wire_per_approval * 16
    );
}
