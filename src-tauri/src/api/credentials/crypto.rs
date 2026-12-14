//! Deterministic credential digests and Fr-scalar helpers.
//!
//! Pure functions only — no HTTP/`AppError` surface. Split out of the
//! credentials module so the commit-id domain separation and the strict `parse_fr_decimal` decoder can be unit-tested in isolation and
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

// ── ADR-0048 step 7: version 2 (BLAKE3) SBT commitment ─────────────────────

/// Commitment version stored in `key_credentials.commitment_version` for a
/// BLAKE3 commitment (ADR-0048). Version 1 is the Pedersen commitment on Baby
/// Jubjub, which is no longer issued and is removed in step 8.
pub(super) const SBT_COMMITMENT_V2: i16 = 2;

/// Attribute digest for a version 2 commitment:
/// `m = BLAKE3("OLY:SBT:OPEN:V2" || jcs(details))`.
///
/// `details` goes through the same Olympus canonicalisation as
/// [`compute_commit_id`]; see [`canonical_details_bytes`] for what a holder
/// must reproduce. Unlike version 1 there is no field reduction: `m` is the
/// raw 32-byte digest, so the opening is plain hex.
pub(super) fn sbt_attribute_digest_v2(
    details: &serde_json::Value,
) -> Result<[u8; 32], olympus_crypto::canonical::CanonError> {
    let body = zeroize::Zeroizing::new(canonical_details_bytes(details)?);
    let mut h = blake3::Hasher::new();
    h.update(olympus_crypto::SBT_OPEN_PREFIX_V2);
    h.update(&body);
    Ok(*h.finalize().as_bytes())
}

/// Version 2 commitment: `C = BLAKE3("OLY:SBT:COMMIT:V2" || lp(m) || lp(r))`.
///
/// Hiding rests on `r` being 32 uniformly random bytes that only the holder
/// keeps; binding rests on BLAKE3 collision resistance (ADR-0048's ~85-bit
/// quantum bound).
pub(super) fn sbt_commitment_v2(m: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(olympus_crypto::SBT_COMMIT_PREFIX_V2);
    h.update(&olympus_crypto::length_prefixed(m));
    h.update(&olympus_crypto::length_prefixed(r));
    *h.finalize().as_bytes()
}

/// Compare a claimed opening `(m, r)` with a stored version 2 commitment in
/// constant time.
pub(super) fn verify_sbt_commitment_v2(c: &[u8; 32], m: &[u8; 32], r: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    sbt_commitment_v2(m, r).ct_eq(c).into()
}

/// `commit_id` for a row that carries a version 2 commitment:
///
/// `BLAKE3("OLY:SBT:COMMIT-BIND:V2" || lp(holder_key) || lp(credential_type)
///  || i64be(issued_at_unix) || lp(C))`
///
/// The domain is disjoint from the plaintext-row `OLY:SBT:V1`, from version 1
/// committed rows (`OLY:SBT:COMMIT:V1`) and from the commitment itself
/// (`OLY:SBT:COMMIT:V2`).
pub fn compute_commit_id_for_commitment_v2(
    holder_key: &str,
    credential_type: &str,
    issued_at_unix: i64,
    commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(olympus_crypto::SBT_COMMIT_BIND_PREFIX_V2);
    h.update(&olympus_crypto::length_prefixed(holder_key.as_bytes()));
    h.update(&olympus_crypto::length_prefixed(credential_type.as_bytes()));
    h.update(&issued_at_unix.to_be_bytes());
    h.update(&olympus_crypto::length_prefixed(commitment));
    *h.finalize().as_bytes()
}

/// Decode a lowercase 64-character hex string into 32 bytes. Rejects upper
/// case, so every stored or presented value has exactly one spelling.
pub(crate) fn parse_hex32_lower(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// Parse a decimal string as a BN254 scalar `Fr`, **rejecting** any value
/// that is greater than or equal to the field modulus.
///
/// Audit: the previous implementation used `from_be_bytes_mod_order` which
/// silently reduces — a caller submitting `m + r` (where `r` is the field
/// modulus) would get back `m`, breaking the invariant that a parsed `Fr`
/// is byte-equal to the decimal a holder claims to be presenting.
///
/// This is the choke point for every Fr-shaped field on the credentials
/// surface: stored Pedersen-commitment coordinates and user-supplied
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
    use crate::zk::proof::fr_to_decimal;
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
            sbt_attribute_digest_v2(&too_deep),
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
    // ── Version 2 commitment (ADR-0048 step 7) ─────────────────────────────

    #[test]
    fn v2_attribute_digest_matches_spec_and_ignores_key_order() {
        let a = sbt_attribute_digest_v2(&json!({"role": "journalist", "tier": 2})).expect("JCS");
        let b = sbt_attribute_digest_v2(&json!({"tier": 2, "role": "journalist"})).expect("JCS");
        assert_eq!(a, b);
        let mut h = blake3::Hasher::new();
        h.update(b"OLY:SBT:OPEN:V2");
        h.update(br#"{"role":"journalist","tier":2}"#);
        assert_eq!(a, *h.finalize().as_bytes());
    }

    #[test]
    fn v2_commitment_matches_spec_and_verifies() {
        let m = [7u8; 32];
        let r = [9u8; 32];
        let c = sbt_commitment_v2(&m, &r);
        let mut h = blake3::Hasher::new();
        h.update(b"OLY:SBT:COMMIT:V2");
        h.update(&32u32.to_be_bytes());
        h.update(&m);
        h.update(&32u32.to_be_bytes());
        h.update(&r);
        assert_eq!(c, *h.finalize().as_bytes());
        assert!(verify_sbt_commitment_v2(&c, &m, &r));
        let mut wrong_r = r;
        wrong_r[0] ^= 1;
        assert!(!verify_sbt_commitment_v2(&c, &m, &wrong_r));
        assert!(
            !verify_sbt_commitment_v2(&c, &r, &m),
            "m and r are not interchangeable"
        );
    }

    #[test]
    fn v2_commit_id_matches_spec_and_changes_with_every_field() {
        let c = [3u8; 32];
        let base = compute_commit_id_for_commitment_v2("alice", "press", 17, &c);
        let mut h = blake3::Hasher::new();
        h.update(b"OLY:SBT:COMMIT-BIND:V2");
        h.update(&5u32.to_be_bytes());
        h.update(b"alice");
        h.update(&5u32.to_be_bytes());
        h.update(b"press");
        h.update(&17i64.to_be_bytes());
        h.update(&32u32.to_be_bytes());
        h.update(&c);
        assert_eq!(base, *h.finalize().as_bytes());
        assert_ne!(
            base,
            compute_commit_id_for_commitment_v2("alic", "epress", 17, &c)
        );
        assert_ne!(
            base,
            compute_commit_id_for_commitment_v2("alice", "presS", 17, &c)
        );
        assert_ne!(
            base,
            compute_commit_id_for_commitment_v2("alice", "press", 18, &c)
        );
        assert_ne!(
            base,
            compute_commit_id_for_commitment_v2("alice", "press", 17, &[4u8; 32])
        );
    }

    #[test]
    fn v2_commit_id_is_disjoint_from_commitment_domain() {
        // The commit_id and the commitment use different domains, so a
        // commit_id can never be presented as a commitment or the reverse.
        let m = [1u8; 32];
        let r = [2u8; 32];
        let c = sbt_commitment_v2(&m, &r);
        assert_ne!(c, compute_commit_id_for_commitment_v2("", "", 0, &c));
    }

    #[test]
    fn parse_hex32_lower_is_strict() {
        let ok = "ab".repeat(32);
        assert_eq!(parse_hex32_lower(&ok), Some([0xab; 32]));
        assert!(parse_hex32_lower(&"AB".repeat(32)).is_none());
        assert!(parse_hex32_lower(&"ab".repeat(31)).is_none());
        assert!(parse_hex32_lower(&format!("{}g", "a".repeat(63))).is_none());
        assert!(parse_hex32_lower("").is_none());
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
}
