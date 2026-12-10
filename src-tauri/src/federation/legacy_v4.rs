// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Federation wire v4 checkpoint verification (Poseidon snapshot root, Baby
//! Jubjub signatures). This node no longer produces v4 checkpoints (ADR-0048
//! step 4); peers still running the previous format send them until federation
//! wire v5 replaces this module.

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};

use crate::zk::proof::fr_to_decimal;
use crate::zk::witness::baby_jubjub::BabyJubJubPubKey;

type SigTriple = (String, String, String); // (r8x, r8y, s) as decimal Fr

fn parse_snapshot_path(v: &serde_json::Value) -> Result<(Vec<Fr>, Vec<u8>), String> {
    let path_obj = v
        .as_object()
        .ok_or_else(|| "snapshot_path is not a JSON object".to_owned())?;
    let elements_arr = path_obj
        .get("path_elements")
        .and_then(|x| x.as_array())
        .ok_or_else(|| "snapshot_path.path_elements missing or wrong type".to_owned())?;
    let indices_arr = path_obj
        .get("path_indices")
        .and_then(|x| x.as_array())
        .ok_or_else(|| "snapshot_path.path_indices missing or wrong type".to_owned())?;
    let mut elements: Vec<Fr> = Vec::with_capacity(elements_arr.len());
    for (i, x) in elements_arr.iter().enumerate() {
        let s = x
            .as_str()
            .ok_or_else(|| format!("snapshot_path.path_elements[{i}] is not a string"))?;
        elements.push(hex_to_fr(s)?);
    }
    let mut indices: Vec<u8> = Vec::with_capacity(indices_arr.len());
    for (i, x) in indices_arr.iter().enumerate() {
        let n = x
            .as_u64()
            .ok_or_else(|| format!("snapshot_path.path_indices[{i}] is not a number"))?;
        // SMT inclusion paths are strictly binary (0 = go left / current
        // is left child, 1 = right). Anything else is corrupt snapshot
        // JSON — reject before the silent `as u8` truncation can wrap a
        // bad value (e.g. 257 → 1) into a witness the prover would
        // happily consume and produce a misleading proof from.
        if n > 1 {
            return Err(format!(
                "snapshot_path.path_indices[{i}] is {n}; expected 0 or 1 (binary SMT path bit)"
            ));
        }
        indices.push(n as u8);
    }
    Ok((elements, indices))
}

/// Decode a 64-char hex string into a fixed 32-byte array. Unlike
/// [`hex_to_fr`], this preserves the raw bytes (no field reduction) because the
/// transition digest framing in [`olympus_crypto::persist_message`] hashes the
/// 32-byte roots verbatim.
fn hex_to_bytes32(h: &str) -> Result<[u8; 32], String> {
    let decoded = hex::decode(h).map_err(|e| format!("hex decode: {e}"))?;
    decoded
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 32-byte root, got {} bytes", v.len()))
}

/// Reduce a 32-byte attestation digest (transition or SMT-root) into a BN254
/// scalar via the "mod l" recipe shared with SBT-open signing
/// (`api::credentials::crypto::digest_jcs_to_subgroup_scalar`): reduce the digest
/// modulo the BabyJubjub prime-subgroup order `l`, then map into `Fr`. The
/// BJJ-EdDSA signer/verifier consume this `Fr` as the message scalar.
fn digest_to_subgroup_scalar(digest: &[u8; 32]) -> Fr {
    // Single source of truth for l (shared with the subgroup guards and the
    // SBT-open reduction) so the two signing-digest reductions can't drift.
    let l: num_bigint::BigUint = crate::zk::witness::baby_jubjub::BABYJ_SUBGROUP_ORDER
        .parse()
        .expect("static decimal");
    let reduced = num_bigint::BigUint::from_bytes_be(digest) % l;
    Fr::from_le_bytes_mod_order(&reduced.to_bytes_le())
}

/// BJJ-EdDSA-sign a persistence-challenge answer (ADR-0031 §4), reduced mod l,
/// returning `(r8x, r8y, s)` as canonical decimal `Fr` strings — the same
/// encoding the checkpoint rows use. The digest, including the nonce and
/// status, comes from `olympus_crypto::persistence_challenge_message`.
pub(crate) fn sign_persistence_challenge(
    bjj_key: &[u8; 32],
    answer: &olympus_crypto::PersistenceChallengeAnswer<'_>,
) -> Result<SigTriple, String> {
    let msg = digest_to_subgroup_scalar(&olympus_crypto::persistence_challenge_message(answer));
    let sig = crate::zk::witness::baby_jubjub::sign(bjj_key, msg)
        .map_err(|e| format!("BJJ sign persistence challenge: {e}"))?;
    Ok((
        fr_to_decimal(&sig.r8x),
        fr_to_decimal(&sig.r8y),
        fr_to_decimal(&sig.s),
    ))
}

/// Verify a persisted one-leaf append proof and its authority signature.
/// Returns the exact message scalar signed by BJJ for bundle export.
pub fn verify_append_transition(
    previous_root_hex: &str,
    appended_leaf_hex: &str,
    path_json: &serde_json::Value,
    current_root_dec: &str,
    current_size: i64,
    authority: &BabyJubJubPubKey,
    signature: (&str, &str, &str),
) -> Result<Fr, String> {
    use ark_ff::Zero;

    let Some(last_index) = u64::try_from(current_size)
        .ok()
        .and_then(|size| size.checked_sub(1))
    else {
        return Err("append transition current_size must be positive".to_owned());
    };
    let previous_root = hex_to_fr(previous_root_hex)?;
    let appended_leaf = hex_to_fr(appended_leaf_hex)?;
    let current_root = crate::zk::proof::parse_fr(current_root_dec)
        .map_err(|e| format!("parse current transition root: {e}"))?;
    let (path, indices) = parse_snapshot_path(path_json)?;
    if path.len() != crate::zk::snapshot::DEPTH || indices.len() != crate::zk::snapshot::DEPTH {
        return Err(format!(
            "append transition path must have depth {}",
            crate::zk::snapshot::DEPTH
        ));
    }
    if !olympus_crypto::ledger_snapshot::snapshot_path_matches_index(
        &indices,
        last_index,
        last_index + 1,
    ) {
        return Err("append transition path index does not match current_size - 1".to_owned());
    }
    let derived_previous = crate::zk::poseidon::compute_merkle_root(
        Fr::zero(),
        &path,
        &indices,
        crate::zk::poseidon::NODE_DOMAIN,
    )
    .map_err(|e| format!("derive previous transition root: {e}"))?;
    let derived_current = crate::zk::poseidon::compute_merkle_root(
        appended_leaf,
        &path,
        &indices,
        crate::zk::poseidon::NODE_DOMAIN,
    )
    .map_err(|e| format!("derive current transition root: {e}"))?;
    if derived_previous != previous_root || derived_current != current_root {
        return Err("append transition path does not reconstruct its signed roots".to_owned());
    }

    let current_root_hex = crate::zk::chunk::fr_to_hex(current_root);
    let attestation = olympus_crypto::TransitionAttestation {
        original_root: hex_to_bytes32(previous_root_hex)?,
        snapshot_root: hex_to_bytes32(&current_root_hex)?,
        snapshot_size: current_size,
    };
    let message = digest_to_subgroup_scalar(&attestation.message());
    let parse_signature_component = |name: &str, value: &str| -> Result<Fr, String> {
        let parsed = crate::zk::proof::parse_fr(value)
            .map_err(|e| format!("parse transition {name}: {e}"))?;
        if fr_to_decimal(&parsed) != value {
            return Err(format!(
                "transition {name} is not a canonical decimal field element"
            ));
        }
        Ok(parsed)
    };
    let sig = crate::zk::witness::baby_jubjub::BabyJubJubSignature {
        r8x: parse_signature_component("r8x", signature.0)?,
        r8y: parse_signature_component("r8y", signature.1)?,
        s: parse_signature_component("s", signature.2)?,
    };
    if !crate::zk::witness::baby_jubjub::verify_signature(authority, &sig, message) {
        return Err("append transition signature does not verify".to_owned());
    }
    Ok(message)
}

/// Verify a persisted BLAKE3 SMT root attestation and its authority
/// signature. Rebuilds the digest from the claimed shard/root/checkpoint
/// fields — never trusting a caller-supplied digest — then authenticates
/// the BJJ-EdDSA signature over it. Returns the exact message scalar signed,
/// for bundle export. See ADR-0044.
pub fn verify_smt_root_attestation(
    shard_id: &str,
    ledger_root_hex: &str,
    tree_size: i64,
    blake3_smt_root_hex: &str,
    authority: &BabyJubJubPubKey,
    signature: (&str, &str, &str),
) -> Result<Fr, String> {
    if tree_size <= 0 {
        return Err("SMT root attestation tree_size must be positive".to_owned());
    }
    let attestation = olympus_crypto::SmtRootAttestation {
        shard_id: shard_id.as_bytes().to_vec(),
        ledger_root: hex_to_bytes32(ledger_root_hex)?,
        tree_size,
        blake3_smt_root: hex_to_bytes32(blake3_smt_root_hex)?,
    };
    let message = digest_to_subgroup_scalar(&attestation.message());
    let parse_signature_component = |name: &str, value: &str| -> Result<Fr, String> {
        let parsed = crate::zk::proof::parse_fr(value)
            .map_err(|e| format!("parse smt root attestation {name}: {e}"))?;
        if fr_to_decimal(&parsed) != value {
            return Err(format!(
                "smt root attestation {name} is not a canonical decimal field element"
            ));
        }
        Ok(parsed)
    };
    let sig = crate::zk::witness::baby_jubjub::BabyJubJubSignature {
        r8x: parse_signature_component("r8x", signature.0)?,
        r8y: parse_signature_component("r8y", signature.1)?,
        s: parse_signature_component("s", signature.2)?,
    };
    if !crate::zk::witness::baby_jubjub::verify_signature(authority, &sig, message) {
        return Err("SMT root attestation signature does not verify".to_owned());
    }
    Ok(message)
}

fn hex_to_fr(h: &str) -> Result<Fr, String> {
    if h.len() != 64
        || !h
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(
            "hex field value must be exactly 64 lowercase hexadecimal characters".to_owned(),
        );
    }
    let decoded = hex::decode(h).map_err(|e| format!("hex decode: {e}"))?;
    let value = num_bigint::BigUint::from_bytes_be(&decoded);
    let modulus = num_bigint::BigUint::from_bytes_be(&Fr::MODULUS.to_bytes_be());
    if value >= modulus {
        return Err("hex field value is not a canonical BN254 scalar".to_owned());
    }
    Ok(Fr::from_be_bytes_mod_order(&decoded))
}
