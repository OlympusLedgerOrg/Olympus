//! Strict BN254 scalar-field decimal parsing and formatting.
//!
//! BJJ public keys, EdDSA signatures and checkpoint roots travel as decimal
//! strings. [`parse_fr`] accepts only the canonical in-field form so two
//! encodings can never name the same element; [`fr_to_decimal`] is its
//! inverse. (This module once also parsed snarkjs Groth16 proofs; that went
//! with the Groth16 stack, ADR-0045 step 6.)

use std::str::FromStr;

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use num_bigint::BigUint;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProofError {
    #[error("Field parse error: {0}")]
    Field(String),
}

pub fn parse_fr(s: &str) -> Result<Fr, ProofError> {
    // BN254 scalar elements have at most 77 decimal digits. Enforce the
    // canonical lexical form before invoking BigUint so an otherwise bounded
    // JSON request cannot spend disproportionate CPU/memory parsing a
    // megabyte-long integer or create cross-verifier aliases such as "00".
    if s.is_empty()
        || s.len() > 77
        || !s.bytes().all(|byte| byte.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(ProofError::Field(
            "field element must be a canonical unsigned BN254 decimal".to_owned(),
        ));
    }
    let n = BigUint::from_str(s)
        .map_err(|_| ProofError::Field("field element decimal parse failed".to_owned()))?;
    // Audit: `from_le_bytes_mod_order` silently reduces — it is NOT a
    // validator. An overlarge decimal that reduces to the same field
    // representative would let two encodings name one key, signature or
    // root. Explicitly reject any decimal >= the BN254 scalar
    // field modulus so the parsed `Fr` is byte-equal to its decimal source.
    let modulus = BigUint::from_bytes_le(&Fr::MODULUS.to_bytes_le());
    if n >= modulus {
        return Err(ProofError::Field(
            "field element is outside the BN254 scalar field".to_owned(),
        ));
    }
    Ok(Fr::from_le_bytes_mod_order(&n.to_bytes_le()))
}

/// `Fr` → canonical big-endian decimal string. Inverse of [`parse_fr`], and the
/// single crate-wide helper for emitting BN254 scalars (BJJ pubkeys /
/// signatures, roots) as the decimal strings the offline verifiers expect.
pub fn fr_to_decimal(f: &Fr) -> String {
    BigUint::from_bytes_be(&f.into_bigint().to_bytes_be()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    // BN254 scalar field order (r). parse_fr should reduce this to 0.
    const BN254_SCALAR_R: &str =
        "21888242871839275222246405745257275088548364400416034343698204186575808495617";

    #[test]
    fn parse_fr_handles_zero_and_one() {
        assert_eq!(parse_fr("0").unwrap(), Fr::from(0u64));
        assert_eq!(parse_fr("1").unwrap(), Fr::from(1u64));
    }

    #[test]
    fn parse_fr_rejects_modulus() {
        // r itself reduces to 0 under from_le_bytes_mod_order; strict parsing
        // must reject so an attacker can't submit `r` as a stand-in for `0`
        // in a public signal.
        let r = parse_fr(BN254_SCALAR_R);
        assert!(matches!(r, Err(ProofError::Field(_))));
    }

    #[test]
    fn parse_fr_rejects_modulus_plus_one() {
        // r+1 would reduce to 1. Same attack class as above.
        let mut plus_one = BigUint::from_str(BN254_SCALAR_R).unwrap();
        plus_one += 1u32;
        let r = parse_fr(&plus_one.to_str_radix(10));
        assert!(matches!(r, Err(ProofError::Field(_))));
    }

    #[test]
    fn parse_fr_accepts_modulus_minus_one() {
        // r-1 is the largest in-field value. It must parse to itself.
        let mut minus_one = BigUint::from_str(BN254_SCALAR_R).unwrap();
        minus_one -= 1u32;
        let s = minus_one.to_str_radix(10);
        let fr = parse_fr(&s).expect("r-1 is in-field");
        // Round-trip: fr back to decimal must equal the input.
        let bytes_be = fr.into_bigint().to_bytes_be();
        let round = BigUint::from_bytes_be(&bytes_be);
        assert_eq!(round.to_str_radix(10), s);
    }

    #[test]
    fn parse_fr_rejects_huge_decimal() {
        // 2^300 is well above any BN254 field bound.
        let huge: BigUint = BigUint::from(1u8) << 300usize;
        let r = parse_fr(&huge.to_str_radix(10));
        assert!(matches!(r, Err(ProofError::Field(_))));
    }

    #[test]
    fn parse_fr_rejects_non_decimal_garbage() {
        let r = parse_fr("not-a-number");
        assert!(matches!(r, Err(ProofError::Field(_))));
    }

    #[test]
    fn parse_fr_rejects_noncanonical_and_resource_heavy_decimals() {
        for value in ["", "00", "01", "+1", "-1", " 1", "1 ", "1_0"] {
            assert!(
                matches!(parse_fr(value), Err(ProofError::Field(_))),
                "{value:?} must be rejected"
            );
        }
        let oversized = "9".repeat(1_000_000);
        assert!(matches!(parse_fr(&oversized), Err(ProofError::Field(_))));
    }
}
