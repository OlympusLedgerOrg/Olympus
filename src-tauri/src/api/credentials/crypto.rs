//! Deterministic credential digests and Fr-scalar helpers.
//!
//! Pure functions only — no HTTP/`AppError` surface. Split out of the
//! credentials module so the commit-id / revoke-digest domain separation and
//! the strict `parse_fr_decimal` decoder can be unit-tested in isolation and
//! reused across the crate (bootstrap, federation co-sign, auth, ZK manifest).

// ── Commit-hash helper ──────────────────────────────────────────────────────

/// RFC 8785 JCS canonical encoding of `details` for digest binding.
///
/// Canonicalises via `olympus_crypto::canonical`, so the bytes do not depend on
/// serde_json's ordering. The offline verifiers do not recompute credential
/// digests from `details`. Note this is JCS *structure* plus two Olympus
/// divergences — NFC normalization and exact-decimal number rules — so a stock
/// RFC 8785 library is **not** guaranteed to reproduce it; see
/// `olympus_crypto::canonical`, which is authoritative. `details` is already a
/// parsed `serde_json::Value`, so this round-trips Value -> JSON -> canonical;
/// any rounding applied by that earlier parse is therefore part of the digest.
/// If the shared JCS implementation rejects it, callers must fail closed instead
/// of minting a server-local digest.
fn canonical_details_bytes(
    details: &serde_json::Value,
) -> Result<Vec<u8>, olympus_crypto::canonical::CanonError> {
    let raw = serde_json::to_vec(details)
        .map_err(|e| olympus_crypto::canonical::CanonError::Parse(e.to_string()))?;
    olympus_crypto::canonical::canonicalize_bytes(&raw)
}

/// Compute the deterministic `commit_id` for a credential.
///
/// Length-prefixing every variable-length component prevents
/// field-boundary collisions: a malicious issuer can't construct two
/// `(holder, type, details)` triples that hash to the same `commit_id`
/// by shuffling delimiters.
pub fn compute_commit_id(
    holder_key: &str,
    credential_type: &str,
    issued_at_unix: i64,
    details: &serde_json::Value,
) -> Result<[u8; 32], olympus_crypto::canonical::CanonError> {
    let details_bytes = canonical_details_bytes(details)?;
    let mut h = blake3::Hasher::new();
    h.update(b"OLY:SBT:V1");
    h.update(&(holder_key.len() as u32).to_be_bytes());
    h.update(holder_key.as_bytes());
    h.update(&(credential_type.len() as u32).to_be_bytes());
    h.update(credential_type.as_bytes());
    h.update(&issued_at_unix.to_be_bytes());
    h.update(&(details_bytes.len() as u32).to_be_bytes());
    h.update(&details_bytes);
    Ok(*h.finalize().as_bytes())
}

/// Compute the deterministic `commit_id` for a Pedersen-committed
/// credential.  For committed rows the server has no cleartext `details`
/// to hash, so the commit_id binds the COMMITMENT instead — domain-tagged
/// with `OLY:SBT:COMMIT:V1` so it can never collide with a plaintext-row
/// `commit_id` (which is tagged `OLY:SBT:V1`).
///
/// `commit_id = BLAKE3(
///     "OLY:SBT:COMMIT:V1"
///     | len(holder_key) || holder_key
///     | len(credential_type) || credential_type
///     | issued_at_unix (BE i64)
///     | len(commitment_x_dec) || commitment_x_dec
///     | len(commitment_y_dec) || commitment_y_dec
/// )`
pub fn compute_commit_id_for_commitment(
    holder_key: &str,
    credential_type: &str,
    issued_at_unix: i64,
    commitment_x_dec: &str,
    commitment_y_dec: &str,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(olympus_crypto::SBT_COMMIT_BIND_PREFIX);
    h.update(&(holder_key.len() as u32).to_be_bytes());
    h.update(holder_key.as_bytes());
    h.update(&(credential_type.len() as u32).to_be_bytes());
    h.update(credential_type.as_bytes());
    h.update(&issued_at_unix.to_be_bytes());
    h.update(&(commitment_x_dec.len() as u32).to_be_bytes());
    h.update(commitment_x_dec.as_bytes());
    h.update(&(commitment_y_dec.len() as u32).to_be_bytes());
    h.update(commitment_y_dec.as_bytes());
    *h.finalize().as_bytes()
}

/// Derive the Pedersen message scalar `m` for a credential's `details`.
///
/// `m = (BLAKE3-XOF 64 bytes of SBT_OPEN_PREFIX | len | details) mod l` where
/// `l` is the Baby Jubjub prime-subgroup order. The 64-byte XOF output is
/// interpreted as one big-endian integer and reduced with fixed-schedule,
/// fixed-width arithmetic into a wipe-on-drop
/// [`babyjubjub_permissive::SubgroupScalar`]. The typed
/// result is already in `[0, l)` and can flow directly into
/// [`pedersen::commit_scalars`] without entering copyable arkworks storage. With ≥ 64
/// bytes of XOF entropy reduced mod l (≈ 2²⁵²), the residual bias is < 2⁻²⁵⁶ —
/// indistinguishable from uniform — so no re-hash loop is needed.
///
/// `details` is encoded with Olympus canonicalisation (via
/// `canonical_details_bytes`): JCS/RFC 8785 structure plus two divergences —
/// NFC normalization and exact-decimal numbers — so a stock JCS library is not
/// guaranteed to match. Field ordering still never changes the result.
///
/// To reconstruct `m`, a holder must follow this producer path: the offline
/// verifiers do not derive `m` from `details`. Parse `details` into a
/// `serde_json::Value` (without `arbitrary_precision`), re-serialise it, then
/// canonicalise with `olympus_crypto::canonical::canonicalize_bytes`. The
/// parse comes first, so integers outside the `i64`/`u64` range and
/// non-integer numbers pass through `f64` and may be rounded; encode values
/// that must stay exact as strings. Nesting beyond the canonicaliser's depth
/// limit is rejected. The JavaScript verifier's canonicaliser is not a
/// substitute: it parses numbers as doubles, so it can produce different bytes
/// (e.g. for integers beyond 2^53).
///
/// Only the scalar reduction and downstream Pedersen arithmetic are
/// fixed-schedule; this function's JCS, hashing, allocation, and error paths
/// are not claimed to be constant-time.
pub(super) fn digest_jcs_to_subgroup_scalar(
    details: &serde_json::Value,
) -> Result<babyjubjub_permissive::SubgroupScalar, olympus_crypto::canonical::CanonError> {
    let body = zeroize::Zeroizing::new(canonical_details_bytes(details)?);
    // 64-byte XOF output. Reducing 64 bytes (≈ 2⁵¹²) mod the ≈ 2²⁵² subgroup
    // order leaves bias < 2⁻²⁵⁶ — indistinguishable from uniform. A 32-byte
    // output would have bias ~2⁻⁴ because 2²⁵⁶ ≈ 34 · l; that's acceptable
    // for a *deterministic message digest* (no entropy concern) but we use
    // 64 bytes anyway to keep one consistent reduction recipe across the
    // codebase (matches `random_blinding`).
    let mut hasher = blake3::Hasher::new();
    hasher.update(olympus_crypto::SBT_OPEN_PREFIX);
    hasher.update(b"|");
    hasher.update(&(body.len() as u32).to_be_bytes());
    hasher.update(&body);
    let mut xof = hasher.finalize_xof();
    let mut wide = zeroize::Zeroizing::new([0u8; 64]);
    xof.fill(&mut *wide);

    Ok(babyjubjub_permissive::SubgroupScalar::reduce_wide_be(&wide))
}

/// Compute the deterministic revocation digest. Separated from
/// `commit_id` so a stolen issued-signature can't be replayed as a
/// revocation.
pub(super) fn compute_revoke_digest(commit_id_hex: &str, revoked_at_unix: i64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"OLY:SBT:REVOKE:V1");
    h.update(&(commit_id_hex.len() as u32).to_be_bytes());
    h.update(commit_id_hex.as_bytes());
    h.update(&revoked_at_unix.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Reduce 32 bytes (BLAKE3 digest) into a BN254 scalar `Fr` exactly the
/// way the in-circuit verifier expects.
pub(super) fn digest_to_fr(digest: &[u8; 32]) -> ark_bn254::Fr {
    use ark_ff::PrimeField;
    ark_bn254::Fr::from_le_bytes_mod_order(digest)
}

pub(super) use crate::zk::proof::fr_to_decimal;

/// Parse a decimal string as a BN254 scalar `Fr`, **rejecting** any value
/// that is greater than or equal to the field modulus.
///
/// Audit: the previous implementation used `from_be_bytes_mod_order` which
/// silently reduces — a caller submitting `m + r` (where `r` is the field
/// modulus) would get back `m`, breaking the invariant that a parsed `Fr`
/// is byte-equal to the decimal a holder claims to be presenting.
///
/// This is the choke point for every Fr-shaped field on the credentials
/// surface: stored Pedersen-commitment coordinates, issuer pubkey
/// coordinates, BJJ signature `(R8.x, R8.y, S)` fields, and user-supplied
/// openings `(m, r)`. All of them must round-trip through their original
/// decimal form, so all of them must reject the non-canonical encoding.
pub(crate) fn parse_fr_decimal(s: &str) -> Option<ark_bn254::Fr> {
    use ark_ff::{BigInteger, PrimeField};
    // Reject non-canonical decimals: empty, leading '+'/'-', or leading zeros
    // (other than the literal "0"). Round-trip via `fr_to_decimal` would
    // otherwise quietly lose the leading zero and break the invariant the
    // caller relies on. Audit L-API-2.
    if s.is_empty() {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    let bu: num_bigint::BigUint = s.parse().ok()?;
    let modulus = num_bigint::BigUint::from_bytes_le(&ark_bn254::Fr::MODULUS.to_bytes_le());
    if bu >= modulus {
        return None;
    }
    let bytes = bu.to_bytes_be();
    Some(ark_bn254::Fr::from_be_bytes_mod_order(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk::pedersen;
    use serde_json::json;

    #[test]
    fn commit_id_is_deterministic_and_length_safe() {
        let a = compute_commit_id("alice", "press", 1700000000, &json!({"role": "journalist"}))
            .expect("JCS");
        let b = compute_commit_id("alice", "press", 1700000000, &json!({"role": "journalist"}))
            .expect("JCS");
        assert_eq!(a, b);
        // Length-prefixing prevents holder/type boundary collisions:
        // "ali" + "cepress" cannot collide with "alice" + "press".
        let collision_try =
            compute_commit_id("ali", "cepress", 1700000000, &json!({"role": "journalist"}))
                .expect("JCS");
        assert_ne!(a, collision_try);
    }

    #[test]
    fn commit_id_changes_with_any_field() {
        let base = compute_commit_id("a", "p", 1, &json!({})).expect("JCS");
        assert_ne!(
            base,
            compute_commit_id("b", "p", 1, &json!({})).expect("JCS")
        );
        assert_ne!(
            base,
            compute_commit_id("a", "q", 1, &json!({})).expect("JCS")
        );
        assert_ne!(
            base,
            compute_commit_id("a", "p", 2, &json!({})).expect("JCS")
        );
        assert_ne!(
            base,
            compute_commit_id("a", "p", 1, &json!({"x": 1})).expect("JCS")
        );
    }

    #[test]
    fn revoke_digest_is_distinct_from_commit_id() {
        let cid = hex::encode(compute_commit_id("a", "p", 1, &json!({})).expect("JCS"));
        let rd = compute_revoke_digest(&cid, 1);
        // The two digests are derived from distinct domain tags so they
        // can never collide — an issued signature is not a valid
        // revocation signature and vice versa.
        let bytes = hex::decode(&cid).expect("hex");
        assert_ne!(&rd[..], &bytes[..]);
    }

    // ── Pedersen commitment helpers (PD-3) ─────────────────────────────────

    #[test]
    fn digest_jcs_to_subgroup_scalar_is_deterministic() {
        // Same `details` → same `m`. Property the commitment scheme relies
        // on for holder-side verification.
        let d = json!({"role": "journalist", "tier": 2});
        let a = digest_jcs_to_subgroup_scalar(&d).expect("JCS");
        let b = digest_jcs_to_subgroup_scalar(&d).expect("JCS");
        assert_eq!(*a.expose_field(), *b.expose_field());
    }

    #[test]
    fn digest_jcs_to_subgroup_scalar_matches_biguint_be_oracle() {
        use ark_ff::PrimeField;

        // Pin the pre-migration mapping independently: XOF bytes are one
        // big-endian 512-bit integer reduced modulo the BJJ subgroup order.
        // BigUint is intentionally confined to this public-vector test.
        let details = json!({"role": "journalist", "tier": 2});
        let body = canonical_details_bytes(&details).expect("JCS");
        let mut hasher = blake3::Hasher::new();
        hasher.update(olympus_crypto::SBT_OPEN_PREFIX);
        hasher.update(b"|");
        hasher.update(&(body.len() as u32).to_be_bytes());
        hasher.update(&body);
        let mut xof = hasher.finalize_xof();
        let mut wide = [0u8; 64];
        xof.fill(&mut wide);

        let modulus: num_bigint::BigUint =
            "2736030358979909402780800718157159386076813972158567259200215660948447373041"
                .parse()
                .expect("static subgroup order");
        let expected_integer = num_bigint::BigUint::from_bytes_be(&wide) % modulus;
        let expected = ark_bn254::Fr::from_be_bytes_mod_order(&expected_integer.to_bytes_be());

        let actual = digest_jcs_to_subgroup_scalar(&details).expect("JCS");
        assert_eq!(*actual.expose_field(), expected);
    }

    #[test]
    fn digest_jcs_to_subgroup_scalar_lands_in_subgroup() {
        // The digest MUST be in [0, l) so pedersen::commit accepts it
        // without the subgroup-scalar guard rejecting (which it would for
        // ~1-in-8 raw Fr values). Verify by trying to commit with r=0.
        let d = json!({"x": 1});
        let m = digest_jcs_to_subgroup_scalar(&d).expect("JCS");
        let zero = babyjubjub_permissive::SubgroupScalar::from_canonical_le_bytes(&[0u8; 32])
            .expect("zero is canonical");
        pedersen::commit_scalars(&m, &zero);
    }

    #[test]
    fn non_jcs_details_are_rejected() {
        let mut too_deep = json!(null);
        for _ in 0..65 {
            too_deep = json!([too_deep]);
        }

        assert!(matches!(
            compute_commit_id("a", "p", 1, &too_deep),
            Err(olympus_crypto::canonical::CanonError::DepthExceeded)
        ));
        assert!(matches!(
            digest_jcs_to_subgroup_scalar(&too_deep),
            Err(olympus_crypto::canonical::CanonError::DepthExceeded)
        ));
    }

    #[test]
    fn commit_ids_have_disjoint_domains() {
        // The plaintext-row commit_id (OLY:SBT:V1 tag) and the
        // committed-row commit_id (OLY:SBT:COMMIT:V1 tag) must NEVER
        // collide, even for inputs designed to confuse them. A plaintext
        // row whose `details` happens to contain the same bytes as a
        // commitment's `(x_dec, y_dec)` pair must produce a different
        // commit_id.
        let plain =
            compute_commit_id("alice", "press", 17, &json!({"x": "1", "y": "2"})).expect("JCS");
        let committed = compute_commit_id_for_commitment("alice", "press", 17, "1", "2");
        assert_ne!(
            plain, committed,
            "domain tags must keep plaintext and committed commit_ids structurally disjoint"
        );
    }

    #[test]
    fn commit_id_for_commitment_changes_with_every_field() {
        // Each input field is hashed in — flipping any one must change the
        // output. Catches accidental input shadowing or length-prefix bugs.
        let base = compute_commit_id_for_commitment("alice", "press", 17, "1", "2");
        assert_ne!(
            base,
            compute_commit_id_for_commitment("alic", "epress", 17, "1", "2")
        );
        assert_ne!(
            base,
            compute_commit_id_for_commitment("alice", "presS", 17, "1", "2")
        );
        assert_ne!(
            base,
            compute_commit_id_for_commitment("alice", "press", 18, "1", "2")
        );
        assert_ne!(
            base,
            compute_commit_id_for_commitment("alice", "press", 17, "11", "2")
        );
        assert_ne!(
            base,
            compute_commit_id_for_commitment("alice", "press", 17, "1", "22")
        );
    }
    // ── parse_fr_decimal strict-decoding (audit M-3) ───────────────────────

    /// BN254 scalar field modulus as a decimal string.
    const FR_MODULUS_DEC: &str =
        "21888242871839275222246405745257275088548364400416034343698204186575808495617";

    #[test]
    fn parse_fr_decimal_rejects_modulus() {
        // r itself must NOT silently reduce to 0. The fail-closed contract
        // is what stops a malicious holder from claiming m or r is e.g.
        // 0 while presenting `Fr::MODULUS` as the decimal form.
        assert!(parse_fr_decimal(FR_MODULUS_DEC).is_none());
    }

    #[test]
    fn parse_fr_decimal_rejects_modulus_plus_one() {
        let mut plus_one: num_bigint::BigUint = FR_MODULUS_DEC.parse().unwrap();
        plus_one += 1u32;
        assert!(parse_fr_decimal(&plus_one.to_str_radix(10)).is_none());
    }

    #[test]
    fn parse_fr_decimal_accepts_modulus_minus_one() {
        // Largest in-field value must parse and round-trip.
        let mut minus_one: num_bigint::BigUint = FR_MODULUS_DEC.parse().unwrap();
        minus_one -= 1u32;
        let s = minus_one.to_str_radix(10);
        let fr = parse_fr_decimal(&s).expect("r-1 is in-field");
        assert_eq!(fr_to_decimal(&fr), s);
    }

    #[test]
    fn parse_fr_decimal_rejects_huge_decimal() {
        let huge: num_bigint::BigUint = num_bigint::BigUint::from(1u8) << 300usize;
        assert!(parse_fr_decimal(&huge.to_str_radix(10)).is_none());
    }

    #[test]
    fn parse_fr_decimal_rejects_non_numeric() {
        assert!(parse_fr_decimal("not a number").is_none());
    }

    #[test]
    fn opening_round_trips_through_commit_verify() {
        // End-to-end without touching DB / HTTP: m comes from details,
        // r is a fresh random, commit(m, r) == C, verify with the same
        // opening recovers C, verify with a wrong opening does not.
        let details = json!({"role": "journalist", "verified": true});
        let m = digest_jcs_to_subgroup_scalar(&details).expect("JCS");
        let r = pedersen::random_blinding_scalar(&mut rand::thread_rng());
        let c = pedersen::commit_scalars(&m, &r);
        let exposed_m = m.expose_field();
        let exposed_r = r.expose_field();
        // Correct opening verifies.
        assert!(pedersen::verify(&c, *exposed_m, *exposed_r).expect("verify"));
        // Modifying r breaks verify.
        assert!(
            !pedersen::verify(&c, *exposed_m, *exposed_r + ark_bn254::Fr::from(1u64))
                .expect("verify")
        );
    }
}
