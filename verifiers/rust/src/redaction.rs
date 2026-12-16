//! ADR-0030 **V3 signed-Merkle redaction bundle** offline verifier (Phase 3).
//!
//! Independent Rust re-fold + re-verify of the cross-language vectors in
//! `verifiers/test_vectors/redaction_vectors.json`, mirroring ADR-0030 §3:
//!
//!   1. structural checks (N == len, 2 ≤ N ≤ 2¹⁶, strictly-ascending-unique ids,
//!      ooxml-part dense 0..N-1 + a label per entry),
//!   2. per-format revealed-leaf reconstruction (slice + the §3 `content_bytes`
//!      rule per format),
//!   3. the variable-depth fold (pad `Fr(0)` to `2^⌈log2 N⌉`; `domain_node(2,…)`)
//!      == `original_root`,
//!   4. recompute `table_hash` + the signing payload, verify the Ed25519 issuer
//!      signature, recompute + check the `nullifier`,
//!   plus the canonical-form REJECT rules (no `% l`/`% r` reduction — out-of-range
//!   `leaf_hex` / `blinding_decimal` / `recipient_id` are hard-rejected).
//!
//! Poseidon: the vendored `light-poseidon` (the same impl `olympus_crypto`'s
//! `poseidon_hash` is pinned against). Pedersen: this crate's [`crate::pedersen`]
//! Baby Jubjub code. The genuinely-independent cross-check is the JavaScript
//! verifier's local Poseidon/Baby Jubjub implementation; this Rust leg
//! independently re-folds + re-verifies the *same* vectors against a second
//! Poseidon/Baby Jubjub stack. Ed25519 remains the separate outer bundle
//! signature described in step 4 above.
//!
//! **V4 (ADR-0048 step 7).** The same bundle shape, segmenters and checks,
//! with the Poseidon/Pedersen leaf and fold replaced by BLAKE3: a revealed row
//! carries a 64-hex `blinding_hex` (never `blinding_decimal`), its leaf is
//! `BLAKE3(OLY:REDACT:LEAF:V1 || C)` over the commitment
//! `C = BLAKE3(OLY:REDACT:COMMIT:V1 || lp(content) || lp(blinding))`, the fold
//! pads with 32 zero bytes under `OLY:REDACT:NODE:V1`, and the table and signed
//! payload use the `:V4` domains. A bundle states its version; a row carrying
//! the other version's blinding field is refused rather than ignored. These
//! re-derive `olympus_crypto::redaction_v4` independently and are pinned by
//! `verifiers/test_vectors/redaction_v4_vectors.json`.
//!
//! **V5 (ADR-0048 step 5).** V4's commitment, table and nullifier under the
//! `OLY:REDACTION_BUNDLE:V5` payload domain, signed by an SLH-DSA-SHA2-256s
//! redaction issuer key instead of Ed25519. [`verify_bundle_v5`] resolves the
//! bundle's key ID against keys the caller pins and verifies
//! `BLAKE3(OLY:REDACTION:PQ:V1 || lp(key_id) || BLAKE3(payload))` with
//! `OLY:REDACTION:PQ:V1` as the FIPS 205 context. Pinned by
//! `verifiers/test_vectors/redaction_v5_bundle_vectors.json`.

use std::collections::{BTreeMap, HashSet};

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use ed25519_dalek::{Signature, VerifyingKey};
use light_poseidon::{Poseidon, PoseidonBytesHasher};
use num_bigint::BigUint;

use crate::pedersen::{parse_dec, Curve};
use crate::slh_dsa;

const OBJ_DOMAIN: &[u8] = b"OLY:REDACTION:OBJ:V1";
const BUNDLE_V3_PREFIX: &[u8] = b"OLY:REDACTION_BUNDLE:V3";
const TABLE_V3_PREFIX: &[u8] = b"OLY:REDACTION:TABLE:V3";
const NULLIFIER_V1_PREFIX: &[u8] = b"OLY:REDACTION:NULLIFIER:V1";

// ADR-0048 step 7: the BLAKE3 commitment V4 bundles fold over (mirror
// olympus_crypto::redaction_v4).
const V4_CONTENT_DOMAIN: &[u8] = b"OLY:REDACT:CONTENT:V1";
const V4_COMMIT_DOMAIN: &[u8] = b"OLY:REDACT:COMMIT:V1";
const V4_LEAF_DOMAIN: &[u8] = b"OLY:REDACT:LEAF:V1";
const V4_NODE_DOMAIN: &[u8] = b"OLY:REDACT:NODE:V1";
const BUNDLE_V4_PREFIX: &[u8] = b"OLY:REDACTION_BUNDLE:V4";
const TABLE_V4_PREFIX: &[u8] = b"OLY:REDACTION:TABLE:V4";

// ADR-0048 step 5: the V5 payload domain and the SLH-DSA issuer signature
// (mirror olympus_crypto::redaction_v5).
const BUNDLE_V5_PREFIX: &[u8] = b"OLY:REDACTION_BUNDLE:V5";
const REDACTION_PQ_KEY_DOMAIN_V1: &[u8] = b"OLY:REDACTION:PQ:KEY:V1";
const REDACTION_PQ_DOMAIN_V1: &[u8] = b"OLY:REDACTION:PQ:V1";
/// The only suite a V5 bundle may name.
pub const REDACTION_PQ_SUITE: &str = "slh-dsa-sha2-256s";

const MAX_REDACTION_SEGMENTS: u64 = 1 << 16;
/// Formats this verifier will certify.
///
/// `pdf-textrun` was admitted once RFC-0001 made its leaf set a **partition of
/// the artifact**. Before that it was refused, and no verifier-side check could
/// have rescued it: a verifier cannot constrain bytes the commitment never
/// covered, and that format committed words alone. Every operator, coordinate,
/// inter-word byte, and whole non-content object was covered by nothing.
///
/// What changed, all producer-side:
///   * **skeleton leaves** — one per content object, over its whole logical body
///     with the word spans and the `/Length` value elided, as length-prefixed
///     runs. Binds the operators, coordinates, and dictionary entries.
///   * **object leaves** — one per non-content object, the same primitive
///     `pdf-xref-stream` uses over the same bytes. Binds images and fonts.
///   * **hex operands are word sources.** They used to be skipped, which made
///     `<48656c6c6f> Tj` an uncommitted channel for re-showing "redacted" text
///     that no leaf covered and no span inspected.
///   * **redacted spans are real.** A redacted word carries a destruction token
///     (`REDACTED`, or a same-length ASCII-`0` run for hex), so the
///     "were the bytes destroyed" check has something to inspect rather than the
///     vacuous `artifact[0..0]` the omit-based re-emit produced.
///
/// This arm re-derives all of it from the artifact — the tokenizer, the word
/// spans, the skeleton runs — and never reads the bundle's `label` to decide a
/// segment's kind.
const FORMATS: [&str; 6] = [
    "pdf-object",
    "pdf-xref-stream",
    "text-line",
    "ooxml-part",
    "pdf-textrun",
    "xml-word",
];
/// Formats that are recognised but refused, with the reason surfaced to the
/// caller so a rejection is never mistaken for an unknown/typo'd tag.
///
/// Empty: RFC-0001 promoted `pdf-textrun` and RFC-0002 step 2 promoted
/// `xml-word`. Kept because the mechanism is how a future format gets refused
/// *by name* rather than falling through to "unknown format", which would be
/// indistinguishable from a typo.
const REJECTED_FORMATS: [(&str, &str); 0] = [];
/// Destruction token written over a redacted word inside a literal `( … )`
/// operand. Must match `pdf_textrun::REDACTED_WORD_TOKEN` byte for byte.
const REDACTED_WORD_TOKEN: &[u8] = b"REDACTED";
/// Destruction token written over a redacted `xml-word` word. Must equal
/// `xml_word::REDACTED_XML_WORD` byte for byte: eight bytes, no `<`, `&` or
/// whitespace, so it stays exactly one word and leaks no length.
const REDACTED_XML_WORD_TOKEN: &[u8] = b"REDACTED";
const REDACTION_TEXT_TOKEN: &[u8] = b"[REDACTED]\n";
/// pdf-xref-stream trim charset (ADR-0030 §3): SP, TAB, CR, LF, FF, NUL. Includes
/// NUL (0x00) and FF (0x0c), which Rust `is_ascii_whitespace` EXCLUDES — hardcode.
const PDF_WS: [u8; 6] = [0x20, 0x09, 0x0d, 0x0a, 0x0c, 0x00];
const ZIP_LOCAL: &[u8; 4] = b"PK\x03\x04";
const ZIP_CENTRAL: &[u8; 4] = b"PK\x01\x02";
const ZIP_EOCD: &[u8; 4] = b"PK\x05\x06";

/// Which commitment a bundle folds over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleVersion {
    /// ADR-0030: Pedersen on Baby Jubjub, Poseidon leaf and fold, decimal
    /// blindings.
    V3,
    /// ADR-0048 step 7: the BLAKE3 commitment, leaf and fold, hex blindings.
    V4,
    /// ADR-0048 step 5: V4's commitment and table, the V5 payload domain and
    /// an SLH-DSA-SHA2-256s issuer signature.
    V5,
}

impl BundleVersion {
    /// V4 and V5 fold over the BLAKE3 commitment; V3 over Pedersen/Poseidon.
    fn is_blake3(self) -> bool {
        matches!(self, BundleVersion::V4 | BundleVersion::V5)
    }
}

/// A V5 bundle's `slh_dsa` block.
#[derive(Debug, Clone)]
pub struct PqIssuerSignature {
    pub suite: String,
    pub key_id_hex: String,
    pub signature_hex: String,
}

/// A bundle segment row, as carried in the JSON bundle. A revealed V3 row
/// carries `blinding_decimal`; a revealed V4 row carries `blinding_hex`.
#[derive(Debug, Clone)]
pub struct Segment {
    pub segment_id: u32,
    pub redacted: bool,
    pub artifact_offset: u64,
    pub artifact_length: u64,
    pub label: Option<String>,
    pub blinding_decimal: Option<String>,
    pub blinding_hex: Option<String>,
    pub leaf_hex: Option<String>,
}

/// A V3, V4 or V5 bundle. `artifact_hex` is the redacted artifact bytes (present for the
/// fold-bearing vectors; absent for the byte-dump layout fixture). V3 and V4
/// carry the Ed25519 `signature_hex`; V5 carries `slh_dsa` and an empty
/// `signature_hex`.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub version: BundleVersion,
    pub original_root: String,
    pub format: String,
    pub segment_count: u64,
    pub recipient_id: String,
    pub artifact_hex: Option<String>,
    pub segments: Vec<Segment>,
    pub nullifier: String,
    pub signature_hex: String,
    pub slh_dsa: Option<PqIssuerSignature>,
}

/// Verification failure with a stable reason string (asserted by the tests).
#[derive(Debug, PartialEq, Eq)]
pub struct RejectReason(pub &'static str);

type VResult = Result<(), RejectReason>;

fn reject(r: &'static str) -> VResult {
    Err(RejectReason(r))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ArtifactSpan {
    segment_id: u32,
    offset: u64,
    length: u64,
    label: Option<String>,
    /// `pdf-textrun` only: what this segment is, re-derived from the artifact
    /// rather than taken from the bundle.
    ///
    /// The other formats have one segment kind, so the slice at the span *is*
    /// the committed content. `pdf-textrun` has three, and they differ in both
    /// what the committed preimage is and what a redacted span must contain — so
    /// the kind has to be carried alongside the span, and it has to be the
    /// verifier's own conclusion. Trusting the bundle's `label` here would let a
    /// producer relabel a word as a container and skip the destruction check.
    kind: Option<TextRunKind>,
}

/// A segment kind the verifier re-derives from the artifact, for the formats
/// whose leaves are not a plain slice (the word formats' container leaves).
#[derive(Clone, PartialEq, Eq, Debug)]
enum TextRunKind {
    /// A word inside a literal `( … )` show operand. Redacts to `REDACTED`.
    WordLiteral,
    /// A whole hex `< … >` show operand. Redacts to a same-length ASCII-`0` run.
    WordHex,
    /// A container leaf — a content object's skeleton or a non-content object's
    /// body. Carries its recomputed preimage, because for a skeleton the
    /// committed bytes are *not* the artifact slice: they are the slice with the
    /// word spans and the `/Length` value elided, re-encoded as length-prefixed
    /// runs. Never redactable.
    Container(Vec<u8>),
    /// The one `xml-word` skeleton leaf: the whole-document preimage with every
    /// word span elided as a length-prefixed run. Never redactable.
    XmlWordSkeleton(Vec<u8>),
}

// ── helpers ──────────────────────────────────────────────────────────────────

fn lp(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + b.len());
    v.extend_from_slice(&(b.len() as u32).to_be_bytes());
    v.extend_from_slice(b);
    v
}

fn bn254_r() -> BigUint {
    parse_dec("21888242871839275222246405745257275088548364400416034343698204186575808495617")
        .unwrap()
}

fn bjj_l() -> BigUint {
    parse_dec("2736030358979909402780800718157159386076813972158567259200215660948447373041")
        .unwrap()
}

/// 32-byte big-endian of a `BigUint` (must fit in 32 bytes).
fn biguint_to_be32(n: &BigUint) -> [u8; 32] {
    let be = n.to_bytes_be();
    let mut p = [0u8; 32];
    p[32 - be.len()..].copy_from_slice(&be);
    p
}

/// 32-byte big-endian lowercase hex of an `Fr`.
fn fr_to_hex(f: &Fr) -> String {
    hex::encode(biguint_to_be32(&BigUint::from_bytes_be(
        &f.into_bigint().to_bytes_be(),
    )))
}

// ── canonical-form validators (REJECT, do not reduce) ─────────────────────────

fn is_canonical_decimal(s: &str) -> bool {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    !(s.len() > 1 && s.starts_with('0'))
}

fn valid_recipient(s: &str) -> bool {
    is_canonical_decimal(s) && parse_dec(s).map(|v| v < bn254_r()).unwrap_or(false)
}

fn valid_blinding(s: &str) -> bool {
    is_canonical_decimal(s) && parse_dec(s).map(|v| v < bjj_l()).unwrap_or(false)
}

fn valid_field_hex(s: &str) -> bool {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    match hex::decode(s) {
        Ok(raw) => BigUint::from_bytes_be(&raw) < bn254_r(),
        Err(_) => false,
    }
}

/// Any 32-byte value as 64 lowercase hex: a V4 root, leaf or blinding. BLAKE3
/// outputs span the full 256 bits, so there is no range check.
fn valid_hex32(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex32(s: &str) -> Result<[u8; 32], RejectReason> {
    let raw = hex::decode(s).map_err(|_| RejectReason("bad hex"))?;
    raw.try_into().map_err(|_| RejectReason("hex not 32 bytes"))
}

// ── BLAKE3 commitment + fold (V4, mirror olympus_crypto::redaction_v4) ─────────

/// `leaf = BLAKE3(LEAF || BLAKE3(COMMIT || lp(content) || lp(blinding)))`,
/// `content = BLAKE3(CONTENT || lp(u32_be(id)) || lp(content_bytes))`.
fn v4_revealed_leaf(segment_id: u32, content_bytes: &[u8], blinding: &[u8; 32]) -> [u8; 32] {
    let content = blake3::Hasher::new()
        .update(V4_CONTENT_DOMAIN)
        .update(&lp(&segment_id.to_be_bytes()))
        .update(&lp(content_bytes))
        .finalize();
    let commitment = blake3::Hasher::new()
        .update(V4_COMMIT_DOMAIN)
        .update(&lp(content.as_bytes()))
        .update(&lp(blinding))
        .finalize();
    *blake3::Hasher::new()
        .update(V4_LEAF_DOMAIN)
        .update(commitment.as_bytes())
        .finalize()
        .as_bytes()
}

/// V4 variable-depth fold: pad 32 zero bytes to `2^⌈log2 N⌉`, fold with
/// `BLAKE3(NODE || left || right)`.
fn v4_fold(leaves: &[[u8; 32]]) -> Result<[u8; 32], RejectReason> {
    if leaves.len() < 2 {
        return Err(RejectReason("fold requires >= 2 leaves"));
    }
    let mut level = leaves.to_vec();
    level.resize(leaves.len().next_power_of_two(), [0u8; 32]);
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| {
                *blake3::Hasher::new()
                    .update(V4_NODE_DOMAIN)
                    .update(&p[0])
                    .update(&p[1])
                    .finalize()
                    .as_bytes()
            })
            .collect();
    }
    Ok(level[0])
}

// ── Poseidon + Pedersen + fold (mirror olympus_crypto::redaction) ─────────────

/// `Poseidon(a, b)` (circom 2-input, domain 0) — equals `olympus_crypto::poseidon_hash`.
fn poseidon2(a: &Fr, b: &Fr) -> Fr {
    let mut h = Poseidon::<Fr>::new_circom(2).expect("circom poseidon");
    let bytes = h
        .hash_bytes_be(&[
            &a.into_bigint().to_bytes_be(),
            &b.into_bigint().to_bytes_be(),
        ])
        .expect("poseidon hash");
    Fr::from_be_bytes_mod_order(&bytes)
}

/// `domain_node(d, l, r) = Poseidon(Poseidon(d, l), r)`.
fn domain_node(d: u64, left: &Fr, right: &Fr) -> Fr {
    let inner = poseidon2(&Fr::from(d), left);
    poseidon2(&inner, right)
}

/// Variable-depth fold (ADR-0030 §1): pad `Fr(0)` to `2^⌈log2 N⌉`, fold domain 2.
fn variable_depth_fold(leaves: &[Fr]) -> Result<Fr, RejectReason> {
    if leaves.len() < 2 {
        return Err(RejectReason("fold requires >= 2 leaves"));
    }
    let n = leaves.len();
    let depth = (usize::BITS - (n - 1).leading_zeros()) as usize;
    let width = 1usize << depth;
    let mut level: Vec<Fr> = leaves.to_vec();
    level.resize(width, Fr::zero());
    for _ in 0..depth {
        level = level
            .chunks(2)
            .map(|p| domain_node(2, &p[0], &p[1])) // NODE=2 (audit L-4 split)
            .collect();
    }
    Ok(level[0])
}

/// `content = reduce_l( BLAKE3_XOF(OBJ_DOMAIN || lp(u32_be(id)) || content_bytes)[..64] )`.
fn content_scalar(segment_id: u32, content_bytes: &[u8]) -> BigUint {
    let mut hasher = blake3::Hasher::new();
    hasher.update(OBJ_DOMAIN);
    hasher.update(&lp(&segment_id.to_be_bytes()));
    hasher.update(content_bytes);
    let mut wide = [0u8; 64];
    hasher.finalize_xof().fill(&mut wide);
    BigUint::from_bytes_be(&wide) % bjj_l()
}

/// `leaf = Poseidon(C.x, C.y)`, `C = content·G + blinding·H` (Pedersen on BJJ).
fn redaction_leaf(curve: &Curve, content: &BigUint, blinding: &BigUint) -> Fr {
    let c = curve.pedersen_commit(content, blinding);
    let cx = Fr::from_be_bytes_mod_order(&biguint_to_be32(&c.x));
    let cy = Fr::from_be_bytes_mod_order(&biguint_to_be32(&c.y));
    poseidon2(&cx, &cy)
}

/// `content_bytes` for a revealed leaf, per the ADR-0030 §3 per-format table.
fn revealed_content_bytes(
    format: &str,
    slice: &[u8],
    label: &str,
    kind: Option<&TextRunKind>,
) -> Result<Vec<u8>, RejectReason> {
    match format {
        // A word's committed bytes ARE the artifact slice. A container's are not:
        // for a skeleton the commitment is over the length-prefixed runs, which
        // `pdf_textrun_spans` recomputed from this artifact.
        "pdf-textrun" => match kind {
            Some(TextRunKind::WordLiteral) | Some(TextRunKind::WordHex) => Ok(slice.to_vec()),
            Some(TextRunKind::Container(preimage)) => Ok(preimage.clone()),
            Some(TextRunKind::XmlWordSkeleton(_)) => {
                Err(RejectReason("pdf-textrun segment kind mismatch"))
            }
            None => Err(RejectReason("pdf-textrun segment kind not derived")),
        },
        // Plain-slice formats: the committed content IS the raw artifact slice
        // (text line block / full pdf object span).
        "pdf-object" | "text-line" => Ok(slice.to_vec()),
        // A word's committed bytes are its artifact slice; the skeleton's are the
        // preimage re-derived from this artifact by `xml_word_spans`.
        "xml-word" => match kind {
            Some(TextRunKind::XmlWordSkeleton(preimage)) => Ok(preimage.clone()),
            None => Ok(slice.to_vec()),
            Some(_) => Err(RejectReason("xml-word segment kind mismatch")),
        },
        "ooxml-part" => {
            // committed = lp(label) || payload
            let mut v = lp(label.as_bytes());
            v.extend_from_slice(slice);
            Ok(v)
        }
        "pdf-xref-stream" => {
            let obj_idx = find_sub(slice, b"obj");
            let end_idx = rfind_sub(slice, b"endobj");
            match (obj_idx, end_idx) {
                (Some(o), Some(e)) if e >= o + 3 => {
                    let mut lo = o + 3;
                    let mut hi = e; // exclusive
                    while lo < hi && PDF_WS.contains(&slice[lo]) {
                        lo += 1;
                    }
                    while hi > lo && PDF_WS.contains(&slice[hi - 1]) {
                        hi -= 1;
                    }
                    Ok(slice[lo..hi].to_vec())
                }
                _ => Err(RejectReason("pdf-xref-stream obj/endobj framing not found")),
            }
        }
        _ => Err(RejectReason("unknown format")),
    }
}

// ── pdf-textrun: content-stream tokenizer + skeleton encoding ────────────────
//
// A byte-exact port of `src-tauri/src/zk/segment/pdf_textrun.rs`. Any divergence
// here does not fail loudly — it makes honest bundles unverifiable and, worse,
// could make a tampered one verify. Three implementations (Rust producer, this,
// and the JavaScript verifier) must agree on every byte, which is why the
// cross-language vectors pin the tokenizer output directly and not just the
// end-to-end verdict.

/// PDF whitespace, matching the producer's `is_ws` exactly — including NUL and
/// FF, which Rust's `is_ascii_whitespace` excludes.
fn tr_is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0x00)
}

/// Index just past the `)` matching the `(` at `open`, handling `\`-escapes and
/// balanced inner parens.
fn tr_scan_literal_string(b: &[u8], open: usize) -> usize {
    let mut i = open + 1;
    let mut depth = 1usize;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    i
}

/// One show-string operand: byte range and whether it is a hex string.
type TrShowRange = (usize, usize, bool);

/// One operand group: its show strings, and whether a `TJ` array terminated it.
type TrShowGroup = (Vec<TrShowRange>, bool);

/// A buffered operand also records whether it sat inside an array.
type TrPendingOperand = (usize, usize, bool, bool);

/// Show-string groups. PDF is postfix, so operands are buffered and resolved
/// when a `Tj` / `TJ` / `'` / `"` operator arrives. A `TJ` array is one group
/// (so adjacent pieces can join into one word); a string outside the array is
/// its own group.
fn tr_show_string_groups(b: &[u8]) -> Vec<TrShowGroup> {
    let mut groups: Vec<TrShowGroup> = Vec::new();
    let mut pending: Vec<TrPendingOperand> = Vec::new();
    let mut array_depth = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if tr_is_ws(c) {
            i += 1;
        } else if c == b'(' {
            let end = tr_scan_literal_string(b, i);
            pending.push((i, end, false, array_depth > 0));
            i = end;
        } else if c == b'<' {
            if b.get(i + 1) == Some(&b'<') {
                let mut depth = 1usize;
                i += 2;
                while i + 1 < b.len() && depth > 0 {
                    if &b[i..i + 2] == b"<<" {
                        depth += 1;
                        i += 2;
                    } else if &b[i..i + 2] == b">>" {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            } else {
                let open = i;
                i += 1;
                while i < b.len() && b[i] != b'>' {
                    i += 1;
                }
                i = (i + 1).min(b.len());
                pending.push((open, i, true, array_depth > 0));
            }
        } else if c == b'[' {
            array_depth += 1;
            i += 1;
        } else if c == b']' {
            array_depth = array_depth.saturating_sub(1);
            i += 1;
        } else if c == b'/' {
            i += 1;
            while i < b.len()
                && !tr_is_ws(b[i])
                && !matches!(b[i], b'(' | b'<' | b'[' | b']' | b'/' | b'{' | b'}' | b'%')
            {
                i += 1;
            }
        } else if matches!(c, b'{' | b'}' | b')' | b'>') {
            i += 1;
        } else if c == b'\'' || c == b'"' {
            for r in pending.drain(..) {
                groups.push((vec![(r.0, r.1, r.2)], false));
            }
            i += 1;
        } else if c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.') {
            i += 1;
            while i < b.len()
                && (b[i].is_ascii_digit() || matches!(b[i], b'+' | b'-' | b'.' | b'e' | b'E'))
            {
                i += 1;
            }
        } else if c.is_ascii_alphabetic() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'*') {
                i += 1;
            }
            let op = &b[s..i];
            if op == b"Tj" || op == b"TJ" {
                let is_tj = op == b"TJ";
                let mut array_group = Vec::new();
                for r in pending.drain(..) {
                    if is_tj && r.3 {
                        array_group.push((r.0, r.1, r.2));
                    } else {
                        groups.push((vec![(r.0, r.1, r.2)], false));
                    }
                }
                if !array_group.is_empty() {
                    groups.push((array_group, true));
                }
            } else {
                pending.clear();
            }
        } else {
            i += 1;
        }
    }
    groups
}

/// True when two TJ pieces are separated only by string delimiters, kerning
/// numbers and whitespace. Must match the producer.
fn tr_join_gap_is_safe(content: &[u8], from: usize, to: usize) -> bool {
    from <= to
        && content[from..to]
            .iter()
            .all(|&b| tr_is_ws(b) || matches!(b, b')' | b'(' | b'0'..=b'9' | b'+' | b'-' | b'.'))
}

/// Word ranges in stream order as `(start, end, is_hex)`. A literal operand
/// splits on whitespace; a hex operand is one word whole (RFC-0001 Q1). Adjacent
/// TJ pieces with no space join into one range, exactly as the producer commits
/// them.
fn tr_word_ranges(content: &[u8]) -> Vec<(usize, usize, bool)> {
    let mut words: Vec<(usize, usize, bool)> = Vec::new();
    for (strings, is_tj) in tr_show_string_groups(content) {
        let mut previous_ended_a_word = false;
        let mut previous_word_end = 0usize;
        let mut previous_hex = false;
        for (s, e, is_hex) in strings {
            let (cs, ce) = (s + 1, e.saturating_sub(1));
            let mut pieces: Vec<(usize, usize, bool)> = Vec::new();
            if cs < ce {
                if is_hex {
                    pieces.push((cs, ce, true));
                } else {
                    let mut i = cs;
                    while i < ce {
                        if tr_is_ws(content[i]) {
                            i += 1;
                            continue;
                        }
                        let ws = i;
                        while i < ce && !tr_is_ws(content[i]) {
                            i += 1;
                        }
                        pieces.push((ws, i, false));
                    }
                }
            }
            let starts_at_content_start = pieces.first().is_some_and(|p| p.0 == cs);
            for (index, &(ws, we, piece_is_hex)) in pieces.iter().enumerate() {
                let joins = is_tj
                    && index == 0
                    && previous_ended_a_word
                    && starts_at_content_start
                    && !previous_hex
                    && !piece_is_hex
                    && tr_join_gap_is_safe(content, previous_word_end, cs);
                if joins {
                    if let Some(last) = words.last_mut() {
                        last.1 = we;
                    }
                } else {
                    words.push((ws, we, piece_is_hex));
                }
            }
            previous_ended_a_word = pieces.last().is_some_and(|p| p.1 == ce);
            previous_word_end = pieces.last().map_or(ce, |p| p.1);
            previous_hex = pieces.last().map_or(is_hex, |p| p.2);
        }
    }
    words
}

/// Byte range of the `/Length` **value**. `/Length1` / `/Length2` are real
/// font-descriptor keys sharing the prefix, so the key must be followed by
/// whitespace or a delimiter.
fn tr_length_value_span(body: &[u8]) -> Option<(usize, usize)> {
    let mut from = 0usize;
    let after_key = loop {
        let hit = from + find_sub(&body[from..], b"/Length")?;
        let after = hit + b"/Length".len();
        match body.get(after) {
            Some(&c)
                if tr_is_ws(c) || matches!(c, b'/' | b'[' | b']' | b'<' | b'>' | b'(' | b')') =>
            {
                break after
            }
            None => return None,
            _ => from = after,
        }
    };
    let mut i = after_key;
    while i < body.len() && tr_is_ws(body[i]) {
        i += 1;
    }
    let start = i;
    while i < body.len() && body[i].is_ascii_digit() {
        i += 1;
    }
    (i > start).then_some((start, i))
}

/// Length-prefixed encoding of the runs between `elided` spans. Returns `None`
/// on a malformed elision list rather than panicking — here the list comes from
/// attacker-supplied artifact bytes, where a panic is a denial of service.
fn tr_skeleton_preimage(body: &[u8], elided: &[(usize, usize)]) -> Option<Vec<u8>> {
    let mut prev_end = 0usize;
    for &(s, e) in elided {
        if s < prev_end || e < s || e > body.len() {
            return None;
        }
        prev_end = e;
    }
    let mut out = Vec::with_capacity(body.len() + 4 * (elided.len() + 1));
    let push = |out: &mut Vec<u8>, run: &[u8]| {
        out.extend_from_slice(&(run.len() as u32).to_be_bytes());
        out.extend_from_slice(run);
    };
    let mut cur = 0usize;
    for &(s, e) in elided {
        push(&mut out, &body[cur..s]);
        cur = e;
    }
    push(&mut out, &body[cur..]);
    Some(out)
}

/// Strip `N G obj … endobj` framing to the trimmed logical body.
fn tr_object_body(framed: &[u8]) -> Option<(usize, usize)> {
    let o = find_sub(framed, b"obj")?;
    let e = rfind_sub(framed, b"endobj")?;
    if e < o + 3 {
        return None;
    }
    let (mut lo, mut hi) = (o + 3, e);
    while lo < hi && PDF_WS.contains(&framed[lo]) {
        lo += 1;
    }
    while hi > lo && PDF_WS.contains(&framed[hi - 1]) {
        hi -= 1;
    }
    Some((lo, hi))
}

/// The uncompressed stream payload of a content object body, as `(start, end)`.
///
/// **Returns `None` for any object carrying a `/Filter`.** That is the whole
/// reason this verifier needs no inflate implementation: the producer re-emits
/// every content object uncompressed, so a filtered object in the artifact is by
/// definition *not* a content object — it is a non-content object copied through
/// verbatim, and it gets a plain object leaf instead.
///
/// This is also what makes the verifier's content/non-content split agree with
/// the producer's. The producer classifies on the ORIGINAL bytes (where a content
/// stream may be Flate-compressed); the verifier classifies on the ARTIFACT
/// (where the same object is uncompressed). Both land on the same set.
fn tr_stream_payload(body: &[u8]) -> Option<(usize, usize)> {
    let s = find_sub(body, b"stream")?;
    if find_sub(&body[..s], b"/Filter").is_some() {
        return None;
    }
    let mut ds = s + b"stream".len();
    if body.get(ds) == Some(&b'\r') {
        ds += 1;
    }
    if body.get(ds) == Some(&b'\n') {
        ds += 1;
    }
    let mut e = rfind_sub(body, b"endstream")?;
    if e > ds && body[e - 1] == b'\n' {
        e -= 1;
    }
    if e > ds && body[e - 1] == b'\r' {
        e -= 1;
    }
    (e >= ds).then_some((ds, e))
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
fn rfind_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

// ── artifact replay parsers ──────────────────────────────────────────────────

fn text_line_spans(
    artifact: &[u8],
    segments: &[Segment],
) -> Result<Vec<ArtifactSpan>, RejectReason> {
    if artifact.is_empty() {
        return Err(RejectReason("empty text artifact"));
    }
    // Text is a variable-width re-emit: a redacted multi-line block becomes one
    // fixed token, so the ORIGINAL line grouping cannot be reconstructed from
    // the artifact's new line count. The signed table is authoritative for its
    // geometry; replay it while requiring exact, gap-free coverage. The later
    // pass checks every redacted range equals REDACTION_TEXT_TOKEN and recomputes
    // every revealed leaf, so signed geometry cannot hide overwritten/appended
    // bytes.
    let mut spans = Vec::with_capacity(segments.len());
    let mut pos = 0usize;
    for segment in segments {
        let offset = usize::try_from(segment.artifact_offset)
            .map_err(|_| RejectReason("artifact span overflow"))?;
        let length = usize::try_from(segment.artifact_length)
            .map_err(|_| RejectReason("artifact span overflow"))?;
        if offset != pos {
            return Err(RejectReason("artifact bytes not fully covered"));
        }
        pos = offset
            .checked_add(length)
            .filter(|&end| end <= artifact.len())
            .ok_or(RejectReason("artifact span overflow"))?;
        spans.push(ArtifactSpan {
            segment_id: segment.segment_id,
            offset: segment.artifact_offset,
            length: segment.artifact_length,
            label: None,
            kind: None,
        });
    }
    if pos != artifact.len() {
        return Err(RejectReason("artifact bytes not fully covered"));
    }
    Ok(spans)
}

fn read_pdf_uint(b: &[u8], mut i: usize) -> Option<(u64, usize)> {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    std::str::from_utf8(&b[start..i])
        .ok()?
        .parse()
        .ok()
        .map(|v| (v, i))
}

fn pdf_object_span(
    b: &[u8],
    offset: usize,
    scan_end: usize,
    expected_id: u32,
    expected_generation: u16,
) -> Option<(usize, usize)> {
    if offset >= scan_end || scan_end > b.len() {
        return None;
    }
    let region = &b[offset..scan_end];
    let (id, i1) = read_pdf_uint(region, 0)?;
    let (generation, i2) = read_pdf_uint(region, i1)?;
    if id != expected_id as u64 || generation != expected_generation as u64 {
        return None;
    }
    let mut kw = i2;
    while kw < region.len() && region[kw].is_ascii_whitespace() {
        kw += 1;
    }
    if region.get(kw..kw + 3) != Some(b"obj")
        || region.get(kw + 3).is_none_or(|c| !c.is_ascii_whitespace())
    {
        return None;
    }
    let first_endobj = find_sub(region, b"endobj")?;
    let stream_kw = find_sub(region, b"stream");
    let rel_end = match stream_kw {
        Some(s) if s < first_endobj => {
            let after_stream = s + b"stream".len();
            let es = find_sub(&region[after_stream..], b"endstream")?;
            let after_endstream = after_stream + es + b"endstream".len();
            find_sub(&region[after_endstream..], b"endobj").map(|r| after_endstream + r)?
        }
        _ => first_endobj,
    };
    Some((offset, offset + rel_end + b"endobj".len()))
}

fn pdf_xref_spans(artifact: &[u8]) -> Result<Vec<ArtifactSpan>, RejectReason> {
    let sx = rfind_sub(artifact, b"startxref").ok_or(RejectReason("pdf startxref missing"))?;
    let (xref_off, _) =
        read_pdf_uint(artifact, sx + b"startxref".len()).ok_or(RejectReason("bad startxref"))?;
    let xref_off = xref_off as usize;
    if xref_off >= artifact.len() || !artifact[xref_off..].starts_with(b"xref") {
        return Err(RejectReason("pdf xref table missing"));
    }

    let mut i = xref_off + b"xref".len();
    let mut entries: BTreeMap<u32, (u64, u16)> = BTreeMap::new();
    let mut parsed_rows = 0u64;
    loop {
        while i < artifact.len() && artifact[i].is_ascii_whitespace() {
            i += 1;
        }
        if artifact[i.min(artifact.len())..].starts_with(b"trailer") {
            break;
        }
        let (start_obj, ni) =
            read_pdf_uint(artifact, i).ok_or(RejectReason("bad xref subsection"))?;
        let (count, ni) = read_pdf_uint(artifact, ni).ok_or(RejectReason("bad xref subsection"))?;
        if count > MAX_REDACTION_SEGMENTS + 1
            || start_obj
                .checked_add(count.saturating_sub(1))
                .is_none_or(|last| last > u32::MAX as u64)
            || parsed_rows
                .checked_add(count)
                .is_none_or(|total| total > MAX_REDACTION_SEGMENTS + 1)
        {
            return Err(RejectReason("pdf xref entry cap exceeded"));
        }
        parsed_rows += count;
        i = ni;
        for k in 0..count {
            let (off, ni) = read_pdf_uint(artifact, i).ok_or(RejectReason("bad xref entry"))?;
            let (gen, ni) = read_pdf_uint(artifact, ni).ok_or(RejectReason("bad xref entry"))?;
            i = ni;
            while i < artifact.len() && artifact[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= artifact.len() {
                return Err(RejectReason("bad xref entry"));
            }
            let ty = artifact[i];
            i += 1;
            if ty == b'n' {
                let obj_id =
                    u32::try_from(start_obj + k).map_err(|_| RejectReason("bad xref entry"))?;
                let generation = u16::try_from(gen).map_err(|_| RejectReason("bad xref entry"))?;
                if entries.insert(obj_id, (off, generation)).is_some() {
                    return Err(RejectReason("duplicate pdf xref object id"));
                }
            } else if ty != b'f' {
                return Err(RejectReason("bad xref entry"));
            }
        }
    }
    if entries.len() < 2 || entries.len() as u64 > MAX_REDACTION_SEGMENTS {
        return Err(RejectReason("artifact segment count mismatch"));
    }
    let mut offsets: Vec<usize> = entries.values().map(|&(off, _)| off as usize).collect();
    offsets.sort_unstable();
    let declared = offsets.len();
    offsets.dedup();
    if offsets.len() != declared {
        return Err(RejectReason("overlapping pdf object offsets"));
    }

    let eof = rfind_sub(artifact, b"%%EOF").ok_or(RejectReason("pdf EOF marker missing"))?;
    let after_eof = eof + b"%%EOF".len();
    if artifact[after_eof..]
        .iter()
        .any(|b| !b.is_ascii_whitespace())
    {
        return Err(RejectReason("hidden bytes after pdf EOF"));
    }

    let mut spans = Vec::with_capacity(entries.len());
    for (&obj_id, &(off, generation)) in &entries {
        let off = off as usize;
        let pos = offsets
            .binary_search(&off)
            .map_err(|_| RejectReason("pdf object offset missing"))?;
        let scan_end = offsets.get(pos + 1).copied().unwrap_or(xref_off);
        let (start, end) = pdf_object_span(artifact, off, scan_end, obj_id, generation)
            .ok_or(RejectReason("malformed pdf object"))?;
        spans.push(ArtifactSpan {
            segment_id: obj_id,
            offset: start as u64,
            length: (end - start) as u64,
            label: None,
            kind: None,
        });
    }
    validate_canonical_pdf_container(artifact, &entries, &spans, xref_off, after_eof)?;
    Ok(spans)
}

fn validate_canonical_pdf_container(
    artifact: &[u8],
    entries: &BTreeMap<u32, (u64, u16)>,
    spans: &[ArtifactSpan],
    xref_off: usize,
    after_eof: usize,
) -> Result<(), RejectReason> {
    let header_len = if artifact.starts_with(b"%PDF-1.7\n") {
        b"%PDF-1.7\n".len()
    } else if artifact.starts_with(b"%PDF-1.4\n") {
        // Legacy V3 bundles used this header; the live producer emits 1.7.
        b"%PDF-1.4\n".len()
    } else {
        return Err(RejectReason("non-canonical pdf container"));
    };

    let mut ordered = spans.to_vec();
    ordered.sort_by_key(|s| s.offset);
    let mut pos = header_len as u64;
    for span in &ordered {
        if span.offset != pos {
            return Err(RejectReason("non-canonical pdf container"));
        }
        pos = span
            .offset
            .checked_add(span.length)
            .ok_or(RejectReason("artifact span overflow"))?;
        let end = pos as usize;
        if end >= xref_off || artifact.get(end) != Some(&b'\n') {
            return Err(RejectReason("non-canonical pdf container"));
        }
        pos += 1;
    }
    if pos as usize != xref_off {
        return Err(RejectReason("non-canonical pdf container"));
    }

    let max_id = entries.keys().copied().max().unwrap_or(0);
    let mut expected = Vec::new();
    expected.extend_from_slice(b"xref\n0 1\n0000000000 65535 f \n");
    let ids: Vec<u32> = entries.keys().copied().collect();
    let mut i = 0usize;
    while i < ids.len() {
        let mut j = i;
        while j + 1 < ids.len() && ids[j + 1] == ids[j] + 1 {
            j += 1;
        }
        expected.extend_from_slice(format!("{} {}\n", ids[i], j - i + 1).as_bytes());
        for id in &ids[i..=j] {
            let (off, generation) = entries[id];
            expected.extend_from_slice(format!("{off:010} {generation:05} n \n").as_bytes());
        }
        i = j + 1;
    }
    if artifact.get(xref_off..xref_off + expected.len()) != Some(expected.as_slice()) {
        return Err(RejectReason("non-canonical pdf container"));
    }
    let mut tail = xref_off + expected.len();
    let trailer_prefix = format!("trailer\n<< /Size {} /Root ", max_id as u64 + 1);
    if artifact.get(tail..tail + trailer_prefix.len()) != Some(trailer_prefix.as_bytes()) {
        return Err(RejectReason("non-canonical pdf container"));
    }
    tail += trailer_prefix.len();
    let (root_id, next) = read_pdf_uint(artifact, tail).ok_or(RejectReason("bad pdf root"))?;
    let (root_generation, next) =
        read_pdf_uint(artifact, next).ok_or(RejectReason("bad pdf root"))?;
    let root_id = u32::try_from(root_id).map_err(|_| RejectReason("bad pdf root"))?;
    let root_generation =
        u16::try_from(root_generation).map_err(|_| RejectReason("bad pdf root"))?;
    if entries.get(&root_id).map(|(_, g)| *g) != Some(root_generation) {
        return Err(RejectReason("pdf root is not an active object"));
    }
    let suffix = format!(" R >>\nstartxref\n{xref_off}\n%%EOF\n");
    if artifact.get(next..next + suffix.len()) != Some(suffix.as_bytes())
        || next + suffix.len() != artifact.len()
        || after_eof + 1 != artifact.len()
    {
        return Err(RejectReason("non-canonical pdf container"));
    }
    Ok(())
}

fn le_u16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn le_u32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(i)?,
        *b.get(i + 1)?,
        *b.get(i + 2)?,
        *b.get(i + 3)?,
    ]))
}

#[derive(Debug)]
struct OoxmlEntry {
    name: String,
    version_needed: u16,
    flags: u16,
    mtime: u16,
    mdate: u16,
    crc: u32,
    size: usize,
    local_header_offset: usize,
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn ooxml_payload_spans(artifact: &[u8]) -> Result<Vec<ArtifactSpan>, RejectReason> {
    let mut i = 0usize;
    let mut spans = Vec::new();
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    while i + 4 <= artifact.len() {
        let sig = &artifact[i..i + 4];
        if sig == ZIP_CENTRAL || sig == ZIP_EOCD {
            break;
        }
        if sig != ZIP_LOCAL {
            return Err(RejectReason("malformed zip local header"));
        }
        let local_header_offset = i;
        let version = le_u16(artifact, i + 4).ok_or(RejectReason("malformed zip local header"))?;
        let flags = le_u16(artifact, i + 6).ok_or(RejectReason("malformed zip local header"))?;
        let method = le_u16(artifact, i + 8).ok_or(RejectReason("malformed zip local header"))?;
        let mtime = le_u16(artifact, i + 10).ok_or(RejectReason("malformed zip local header"))?;
        let mdate = le_u16(artifact, i + 12).ok_or(RejectReason("malformed zip local header"))?;
        let crc = le_u32(artifact, i + 14).ok_or(RejectReason("malformed zip local header"))?;
        let comp_size =
            le_u32(artifact, i + 18).ok_or(RejectReason("malformed zip local header"))? as usize;
        let uncomp_size =
            le_u32(artifact, i + 22).ok_or(RejectReason("malformed zip local header"))? as usize;
        let name_len =
            le_u16(artifact, i + 26).ok_or(RejectReason("malformed zip local header"))? as usize;
        let extra_len =
            le_u16(artifact, i + 28).ok_or(RejectReason("malformed zip local header"))? as usize;
        if !matches!(version, 10 | 20)
            || flags & !0x0800 != 0
            || method != 0
            || mtime != 0
            || !matches!(mdate, 0 | 33)
            || comp_size != uncomp_size
            || extra_len != 0
        {
            return Err(RejectReason("non-canonical ooxml zip entry"));
        }
        let name_start = i + 30;
        let data_start = name_start
            .checked_add(name_len)
            .and_then(|x| x.checked_add(extra_len))
            .ok_or(RejectReason("malformed zip local header"))?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or(RejectReason("malformed zip local header"))?;
        if data_end > artifact.len() {
            return Err(RejectReason("zip data outside artifact"));
        }
        let payload = &artifact[data_start..data_end];
        if crc != crc32(payload) {
            return Err(RejectReason("non-canonical ooxml zip entry"));
        }
        let name = std::str::from_utf8(&artifact[name_start..name_start + name_len])
            .map_err(|_| RejectReason("zip part name not utf8"))?
            .to_string();
        if !seen.insert(name.clone()) {
            return Err(RejectReason("duplicate ooxml part"));
        }
        if spans.len() >= MAX_REDACTION_SEGMENTS as usize {
            return Err(RejectReason("artifact segment count mismatch"));
        }
        spans.push(ArtifactSpan {
            segment_id: spans.len() as u32,
            offset: data_start as u64,
            length: comp_size as u64,
            label: Some(name),
            kind: None,
        });
        entries.push(OoxmlEntry {
            name: spans.last().unwrap().label.clone().unwrap(),
            version_needed: version,
            flags,
            mtime,
            mdate,
            crc,
            size: comp_size,
            local_header_offset,
        });
        i = data_end;
    }
    if spans.len() < 2 || spans.len() > u16::MAX as usize {
        return Err(RejectReason("artifact segment count mismatch"));
    }
    let labels: Vec<String> = spans.iter().map(|s| s.label.clone().unwrap()).collect();
    let sorted = {
        let mut s = labels.clone();
        s.sort();
        s
    };
    if labels != sorted {
        return Err(RejectReason("ooxml parts not deterministically ordered"));
    }
    validate_canonical_ooxml_central_directory(artifact, i, &entries)?;
    Ok(spans)
}

fn validate_canonical_ooxml_central_directory(
    artifact: &[u8],
    central_start: usize,
    entries: &[OoxmlEntry],
) -> Result<(), RejectReason> {
    let mut i = central_start;
    for entry in entries {
        if artifact.get(i..i + 4) != Some(ZIP_CENTRAL) {
            return Err(RejectReason("non-canonical ooxml zip entry"));
        }
        let made_by =
            le_u16(artifact, i + 4).ok_or(RejectReason("non-canonical ooxml zip entry"))?;
        let made_by_system = made_by >> 8;
        let made_by_version = made_by & 0xff;
        let external_attrs =
            le_u32(artifact, i + 38).ok_or(RejectReason("non-canonical ooxml zip entry"))?;
        if !matches!(made_by_system, 0 | 3)
            || !(10..=63).contains(&made_by_version)
            || le_u16(artifact, i + 6) != Some(entry.version_needed)
            || le_u16(artifact, i + 8) != Some(entry.flags)
            || le_u16(artifact, i + 10) != Some(0)
            || le_u16(artifact, i + 12) != Some(entry.mtime)
            || le_u16(artifact, i + 14) != Some(entry.mdate)
            || le_u32(artifact, i + 16) != Some(entry.crc)
            || le_u32(artifact, i + 20) != Some(entry.size as u32)
            || le_u32(artifact, i + 24) != Some(entry.size as u32)
            || le_u16(artifact, i + 30) != Some(0)
            || le_u16(artifact, i + 32) != Some(0)
            || le_u16(artifact, i + 34) != Some(0)
            || le_u16(artifact, i + 36) != Some(0)
            || !matches!(external_attrs, 0 | 0x81a4_0000)
            || le_u32(artifact, i + 42) != Some(entry.local_header_offset as u32)
        {
            return Err(RejectReason("non-canonical ooxml zip entry"));
        }
        let name_len =
            le_u16(artifact, i + 28).ok_or(RejectReason("non-canonical ooxml zip entry"))? as usize;
        let name_start = i + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(RejectReason("non-canonical ooxml zip entry"))?;
        if artifact.get(name_start..name_end) != Some(entry.name.as_bytes()) {
            return Err(RejectReason("non-canonical ooxml zip entry"));
        }
        i = name_end;
    }

    let central_size = i
        .checked_sub(central_start)
        .ok_or(RejectReason("non-canonical ooxml zip entry"))?;
    if artifact.get(i..i + 4) != Some(ZIP_EOCD) {
        return Err(RejectReason("non-canonical ooxml zip entry"));
    }
    let count = entries.len() as u16;
    if le_u16(artifact, i + 4) != Some(0)
        || le_u16(artifact, i + 6) != Some(0)
        || le_u16(artifact, i + 8) != Some(count)
        || le_u16(artifact, i + 10) != Some(count)
        || le_u32(artifact, i + 12) != Some(central_size as u32)
        || le_u32(artifact, i + 16) != Some(central_start as u32)
        || le_u16(artifact, i + 20) != Some(0)
    {
        return Err(RejectReason("non-canonical ooxml zip entry"));
    }
    if i + 22 != artifact.len() {
        return Err(RejectReason("hidden bytes after ooxml EOCD"));
    }
    Ok(())
}

/// Re-derive every `pdf-textrun` segment span and kind from the artifact alone.
///
/// Two id ranges, matching the producer (RFC-0001 Q3):
///   * words `0..W-1` — content objects in obj-id order, words in stream order;
///   * containers `W..N-1` — every object in obj-id order, one leaf each.
///
/// Nothing here reads the bundle. The bundle's declared offsets are compared
/// against these afterwards, and its `label` is never consulted for the kind —
/// otherwise a producer could relabel a word as a container and skip the
/// destruction check.
fn pdf_textrun_spans(artifact: &[u8]) -> Result<Vec<ArtifactSpan>, RejectReason> {
    // Same container parse and canonical-container validation the object formats
    // use: the artifact is the same rebuilt traditional-xref shape, so every byte
    // outside the objects is already pinned and "bytes after %%EOF" is rejected.
    let objects = pdf_xref_spans(artifact)?;

    let mut words: Vec<ArtifactSpan> = Vec::new();
    let mut containers: Vec<ArtifactSpan> = Vec::new();

    for obj in &objects {
        let off = obj.offset as usize;
        let end = off + obj.length as usize;
        if end > artifact.len() {
            return Err(RejectReason("pdf-textrun object span outside artifact"));
        }
        let framed = &artifact[off..end];
        let (blo, bhi) =
            tr_object_body(framed).ok_or(RejectReason("pdf-textrun obj/endobj framing"))?;
        let body = &framed[blo..bhi];

        // Content object iff it is an unfiltered stream that tokenizes to at
        // least one word — the producer's own rule, applied to the artifact.
        let payload = tr_stream_payload(body);
        let derived = payload.and_then(|(ps, pe)| {
            let w = tr_word_ranges(&body[ps..pe]);
            (!w.is_empty()).then_some((ps, pe, w))
        });

        match derived {
            Some((ps, _pe, w)) => {
                for &(ws, we, is_hex) in &w {
                    words.push(ArtifactSpan {
                        segment_id: 0, // assigned below, once W is known
                        offset: (off + blo + ps + ws) as u64,
                        length: (we - ws) as u64,
                        label: None,
                        kind: Some(if is_hex {
                            TextRunKind::WordHex
                        } else {
                            TextRunKind::WordLiteral
                        }),
                    });
                }
                // Skeleton: the body with the word spans and the `/Length` value
                // elided. Committed at ingest over the ORIGINAL content, so it
                // must reproduce here even though words changed length and
                // `/Length` changed with them — that is exactly what eliding
                // those two, and only those two, buys.
                let mut elided = Vec::with_capacity(w.len() + 1);
                if let Some(sp) = tr_length_value_span(body) {
                    // RECOMPUTE the declared /Length before eliding it. The value
                    // is left out of the skeleton because it is not invariant
                    // under redaction — a destruction token of a different length
                    // changes the payload size. That is only safe if something
                    // else constrains it, and this is that something: elided AND
                    // unchecked, a same-digit-count edit would keep every span,
                    // object length, xref offset, and the fold valid, so both
                    // verifiers would accept an artifact whose declared stream
                    // length disagrees with its committed content.
                    let declared = std::str::from_utf8(&body[sp.0..sp.1])
                        .ok()
                        .and_then(|d| d.parse::<usize>().ok())
                        .ok_or(RejectReason("pdf-textrun /Length not a number"))?;
                    if declared != _pe - ps {
                        return Err(RejectReason("pdf-textrun /Length disagrees with payload"));
                    }
                    elided.push(sp);
                }
                for &(ws, we, _) in &w {
                    elided.push((ps + ws, ps + we));
                }
                elided.sort_unstable();
                let preimage = tr_skeleton_preimage(body, &elided)
                    .ok_or(RejectReason("pdf-textrun skeleton elision spans invalid"))?;
                containers.push(ArtifactSpan {
                    segment_id: 0,
                    offset: obj.offset,
                    length: obj.length,
                    label: None,
                    kind: Some(TextRunKind::Container(preimage)),
                });
            }
            None => containers.push(ArtifactSpan {
                segment_id: 0,
                offset: obj.offset,
                length: obj.length,
                label: None,
                kind: Some(TextRunKind::Container(body.to_vec())),
            }),
        }
    }

    let total = words.len() + containers.len();
    if total as u64 > MAX_REDACTION_SEGMENTS {
        return Err(RejectReason("artifact segment count mismatch"));
    }
    let mut out = Vec::with_capacity(total);
    for (i, mut sp) in words.into_iter().chain(containers).enumerate() {
        sp.segment_id = i as u32;
        out.push(sp);
    }
    Ok(out)
}

// ── xml-word: character-data tokenizer + skeleton encoding ──────────────────
//
// A byte-exact port of `src-tauri/src/zk/segment/xml_word.rs` and of the other
// two verifiers' arms. Words are maximal runs of non-XML-whitespace bytes in
// character data; markup is skipped and never tokenized. The signed vectors in
// `verifiers/test_vectors/xml_word_vectors.json` come from the real producer, so
// a tokenizer divergence fails conformance instead of certifying a bundle the
// producer never made.

/// XML whitespace: SP, TAB, CR, LF. Deliberately not `is_ascii_whitespace`,
/// which also admits FF and VT.
fn is_xml_ws(b: u8) -> bool {
    matches!(b, 0x20 | 0x09 | 0x0d | 0x0a)
}

fn xml_find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// Skip one markup construct starting at `bytes[i] == b'<'`; `None` if it is
/// unterminated. Quote tracking keeps `>` inside an attribute value from ending
/// a tag, and `[ … ]` tracking does the same for a DOCTYPE internal subset.
fn xml_skip_markup(bytes: &[u8], i: usize) -> Option<usize> {
    let rest = &bytes[i..];
    if rest.starts_with(b"<!--") {
        return xml_find(bytes, i + 4, b"-->").map(|end| end + 3);
    }
    if rest.starts_with(b"<![CDATA[") {
        return xml_find(bytes, i + 9, b"]]>").map(|end| end + 3);
    }
    if rest.starts_with(b"<?") {
        return xml_find(bytes, i + 2, b"?>").map(|end| end + 2);
    }
    if rest.starts_with(b"<!") {
        let mut j = i + 2;
        let mut in_subset = false;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None => match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'[' => in_subset = true,
                    b']' => in_subset = false,
                    b'>' if !in_subset => return Some(j + 1),
                    _ => {}
                },
            }
            j += 1;
        }
        return None;
    }
    let mut j = i + 1;
    let mut quote: Option<u8> = None;
    while j < bytes.len() {
        let b = bytes[j];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some(j + 1),
                _ => {}
            },
        }
        j += 1;
    }
    None
}

/// Word spans `(start, end)` in document order, with one segment reserved for the skeleton.
fn xml_word_ranges(bytes: &[u8]) -> Result<Vec<(usize, usize)>, RejectReason> {
    let malformed = || RejectReason("xml-word: not valid UTF-8 or unterminated markup");
    std::str::from_utf8(bytes).map_err(|_| malformed())?;
    let mut i = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut words = Vec::new();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            i = xml_skip_markup(bytes, i).ok_or_else(malformed)?;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'<' && !is_xml_ws(bytes[i]) {
            i += 1;
        }
        if i > start {
            if words.len() as u64 == MAX_REDACTION_SEGMENTS - 1 {
                return Err(RejectReason("artifact segment count mismatch"));
            }
            words.push((start, i));
        }
        while i < bytes.len() && is_xml_ws(bytes[i]) {
            i += 1;
        }
    }
    Ok(words)
}

fn xml_skeleton_preimage(bytes: &[u8], words: &[(usize, usize)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 4 * (words.len() + 1));
    let mut pos = 0usize;
    for &(start, end) in words {
        out.extend_from_slice(&lp(&bytes[pos..start]));
        pos = end;
    }
    out.extend_from_slice(&lp(&bytes[pos..]));
    out
}

/// Re-derive every `xml-word` span from the artifact alone: words `0..W-1`, then
/// the one skeleton `W` (whole-artifact span, preimage carried as its kind).
fn xml_word_spans(artifact: &[u8]) -> Result<Vec<ArtifactSpan>, RejectReason> {
    let words = xml_word_ranges(artifact)?;
    if words.is_empty() {
        return Err(RejectReason("xml-word: artifact has no words"));
    }
    let total = words.len() + 1;
    let mut out = Vec::with_capacity(total);
    for (i, &(start, end)) in words.iter().enumerate() {
        out.push(ArtifactSpan {
            segment_id: i as u32,
            offset: start as u64,
            length: (end - start) as u64,
            label: None,
            kind: None,
        });
    }
    out.push(ArtifactSpan {
        segment_id: words.len() as u32,
        offset: 0,
        length: artifact.len() as u64,
        label: None,
        kind: Some(TextRunKind::XmlWordSkeleton(xml_skeleton_preimage(
            artifact, &words,
        ))),
    });
    Ok(out)
}

fn artifact_spans(
    format: &str,
    artifact: &[u8],
    segments: &[Segment],
) -> Result<Vec<ArtifactSpan>, RejectReason> {
    let expected_n = segments.len();
    match format {
        "text-line" => text_line_spans(artifact, segments),
        "pdf-object" | "pdf-xref-stream" => {
            let spans = pdf_xref_spans(artifact)?;
            if spans.len() != expected_n {
                return Err(RejectReason("artifact segment count mismatch"));
            }
            Ok(spans)
        }
        "ooxml-part" => {
            let spans = ooxml_payload_spans(artifact)?;
            if spans.len() != expected_n {
                return Err(RejectReason("artifact segment count mismatch"));
            }
            Ok(spans)
        }
        "pdf-textrun" => {
            let spans = pdf_textrun_spans(artifact)?;
            if spans.len() != expected_n {
                return Err(RejectReason("artifact segment count mismatch"));
            }
            Ok(spans)
        }
        "xml-word" => {
            let spans = xml_word_spans(artifact)?;
            if spans.len() != expected_n {
                return Err(RejectReason("artifact segment count mismatch"));
            }
            Ok(spans)
        }
        _ => Err(RejectReason("unknown format")),
    }
}

fn validate_redacted_bytes(
    format: &str,
    slice: &[u8],
    label: &str,
    kind: Option<&TextRunKind>,
) -> Result<(), RejectReason> {
    match format {
        "pdf-textrun" => match kind {
            // Per-syntax destruction token. A hex operand cannot hold `REDACTED`
            // — that is not valid hex — so it is overwritten with a same-length
            // ASCII-`0` run instead: still valid hex, and no reflow.
            Some(TextRunKind::WordLiteral) => {
                if slice == REDACTED_WORD_TOKEN {
                    Ok(())
                } else {
                    Err(RejectReason("redacted word bytes not destroyed"))
                }
            }
            Some(TextRunKind::WordHex) => {
                if !slice.is_empty() && slice.iter().all(|&b| b == b'0') {
                    Ok(())
                } else {
                    Err(RejectReason("redacted hex word bytes not destroyed"))
                }
            }
            // Container leaves bind the document; hiding one would blank a whole
            // object, and for a skeleton would destroy the very thing that proves
            // the container intact. The producer refuses to build this; refuse to
            // certify it too, rather than assuming the producer was honest.
            _ => Err(RejectReason("pdf-textrun container leaf marked redacted")),
        },
        "xml-word" => match kind {
            // The skeleton binds the whole document; hiding it would destroy the
            // very thing that proves the markup intact. The producer refuses to
            // build this; refuse to certify it too.
            Some(TextRunKind::XmlWordSkeleton(_)) => {
                Err(RejectReason("xml-word skeleton leaf marked redacted"))
            }
            None => {
                if slice == REDACTED_XML_WORD_TOKEN {
                    Ok(())
                } else {
                    Err(RejectReason("redacted xml word bytes not destroyed"))
                }
            }
            Some(_) => Err(RejectReason("xml-word segment kind mismatch")),
        },
        "text-line" => {
            if slice == REDACTION_TEXT_TOKEN {
                Ok(())
            } else {
                Err(RejectReason("redacted text bytes not destroyed"))
            }
        }
        "pdf-object" => {
            let obj_idx = find_sub(slice, b"obj").ok_or(RejectReason("malformed pdf object"))?;
            let end_idx =
                rfind_sub(slice, b"endobj").ok_or(RejectReason("malformed pdf object"))?;
            if end_idx < obj_idx + 3 {
                return Err(RejectReason("malformed pdf object"));
            }
            let inner = &slice[obj_idx + 3..end_idx];
            let mut lo = 0usize;
            let mut hi = inner.len();
            while lo < hi && PDF_WS.contains(&inner[lo]) {
                lo += 1;
            }
            while hi > lo && PDF_WS.contains(&inner[hi - 1]) {
                hi -= 1;
            }
            if &inner[lo..hi] == b"null" {
                Ok(())
            } else {
                Err(RejectReason("redacted pdf bytes not destroyed"))
            }
        }
        "pdf-xref-stream" => {
            if revealed_content_bytes(format, slice, "", None)? == b"null" {
                Ok(())
            } else {
                Err(RejectReason("redacted pdf bytes not destroyed"))
            }
        }
        "ooxml-part" => {
            let lower = label.to_ascii_lowercase();
            if lower.ends_with(".xml") || lower.ends_with(".rels") {
                Err(RejectReason("structural ooxml part was redacted"))
            } else if slice.is_empty() {
                Ok(())
            } else {
                Err(RejectReason("redacted ooxml bytes not destroyed"))
            }
        }
        _ => Err(RejectReason("unknown format")),
    }
}

// ── table_hash / payload / nullifier (mirror olympus_crypto::redaction) ───────

fn table_hash(version: BundleVersion, segments: &[Segment]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(match version {
        BundleVersion::V3 => TABLE_V3_PREFIX,
        // V5 keeps V4's table unchanged.
        BundleVersion::V4 | BundleVersion::V5 => TABLE_V4_PREFIX,
    });
    for s in segments {
        h.update(&s.segment_id.to_be_bytes());
        h.update(&[u8::from(s.redacted)]);
        h.update(&s.artifact_offset.to_be_bytes());
        h.update(&s.artifact_length.to_be_bytes());
        h.update(&lp(s.label.as_deref().unwrap_or("").as_bytes()));
        let blinding = match version {
            BundleVersion::V3 => &s.blinding_decimal,
            BundleVersion::V4 | BundleVersion::V5 => &s.blinding_hex,
        };
        let value_text = if s.redacted {
            s.leaf_hex.as_deref().unwrap_or("")
        } else {
            blinding.as_deref().unwrap_or("")
        };
        h.update(&lp(value_text.as_bytes()));
    }
    *h.finalize().as_bytes()
}

fn signing_payload(
    version: BundleVersion,
    root_hex: &str,
    format: &str,
    n: u32,
    recipient_dec: &str,
    th: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(match version {
        BundleVersion::V3 => BUNDLE_V3_PREFIX,
        BundleVersion::V4 => BUNDLE_V4_PREFIX,
        BundleVersion::V5 => BUNDLE_V5_PREFIX,
    });
    out.extend_from_slice(&lp(root_hex.as_bytes()));
    out.extend_from_slice(&lp(format.as_bytes()));
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(&lp(recipient_dec.as_bytes()));
    out.extend_from_slice(th);
    out
}

fn nullifier(root_raw: &[u8; 32], th: &[u8; 32], recipient_dec: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(NULLIFIER_V1_PREFIX);
    h.update(root_raw);
    h.update(th);
    h.update(&lp(recipient_dec.as_bytes()));
    *h.finalize().as_bytes()
}

// ── full V3 verification ──────────────────────────────────────────────────────

/// Verify a V3 bundle per ADR-0030 §3. `verify_fold` is `false` only for the
/// byte-dump layout fixture (whose `original_root` is a fixed anchor, not a fold).
///
/// The verifier never re-derives per-segment blindings: revealed leaves are
/// recomputed from the artifact slice + the **published** `blinding_decimal`
/// (the `blind_secret` is a server-only producer input, ADR-0030 §3), so it is
/// not a verifier parameter.
///
/// V3 and V4 only; a V5 bundle goes to [`verify_bundle_v5`].
pub fn verify_bundle(
    curve: &Curve,
    bundle: &Bundle,
    issuer_pubkey: &VerifyingKey,
    verify_fold: bool,
) -> VResult {
    if bundle.version == BundleVersion::V5 {
        return reject("V5 bundle needs pinned SLH-DSA keys");
    }
    if bundle.slh_dsa.is_some() {
        return reject("V3/V4 bundle carries slh_dsa");
    }
    let payload = verify_table_and_fold(Some(curve), bundle, verify_fold)?;

    let sig_bytes =
        hex::decode(&bundle.signature_hex).map_err(|_| RejectReason("bad signature hex"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| RejectReason("signature not 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);
    // `verify_strict` (not `verify`): reject the low-order/non-canonical `A`
    // torsion components ed25519_dalek's permissive `verify` would accept, for
    // cross-impl determinism with the JS side (`{ zip215: false }`). L7.
    if issuer_pubkey.verify_strict(&payload, &sig).is_err() {
        return reject("Ed25519 signature invalid");
    }
    check_nullifier(bundle)
}

/// `BLAKE3("OLY:REDACTION:PQ:KEY:V1" || public_key)`.
pub fn redaction_pq_key_id(public_key: &[u8; slh_dsa::PUBLIC_KEY_LEN]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(REDACTION_PQ_KEY_DOMAIN_V1);
    h.update(public_key);
    *h.finalize().as_bytes()
}

/// Verify a V5 bundle (ADR-0048 step 5): the same structure, fold, table and
/// nullifier checks as V4, then the SLH-DSA-SHA2-256s issuer signature against
/// `trusted_keys`, the redaction issuer keys the caller pins. The bundle's key
/// ID must name one of them; a key carried anywhere else is never used.
pub fn verify_bundle_v5(
    bundle: &Bundle,
    trusted_keys: &[[u8; slh_dsa::PUBLIC_KEY_LEN]],
    verify_fold: bool,
) -> VResult {
    if bundle.version != BundleVersion::V5 {
        return reject("not a V5 bundle");
    }
    if !bundle.signature_hex.is_empty() {
        return reject("V5 bundle carries an Ed25519 signature_hex");
    }
    let sig = bundle
        .slh_dsa
        .as_ref()
        .ok_or(RejectReason("V5 bundle missing slh_dsa"))?;
    let payload = verify_table_and_fold(None, bundle, verify_fold)?;

    if sig.suite != REDACTION_PQ_SUITE {
        return reject("unsupported slh_dsa suite");
    }
    if !valid_hex32(&sig.key_id_hex) {
        return reject("non-canonical slh_dsa key_id_hex");
    }
    let key_id = hex32(&sig.key_id_hex)?;
    let canonical_sig = sig.signature_hex.len() == 2 * slh_dsa::SIGNATURE_LEN
        && sig
            .signature_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !canonical_sig {
        return reject("non-canonical slh_dsa signature_hex");
    }
    let signature =
        hex::decode(&sig.signature_hex).map_err(|_| RejectReason("bad slh_dsa signature hex"))?;
    let public_key = trusted_keys
        .iter()
        .find(|pk| redaction_pq_key_id(pk) == key_id)
        .ok_or(RejectReason("slh_dsa key_id not pinned"))?;

    let mut digest = blake3::Hasher::new();
    digest.update(REDACTION_PQ_DOMAIN_V1);
    digest.update(&lp(&key_id));
    digest.update(blake3::hash(&payload).as_bytes());
    if slh_dsa::verify_sha2_256s(
        public_key,
        digest.finalize().as_bytes(),
        REDACTION_PQ_DOMAIN_V1,
        &signature,
    )
    .is_err()
    {
        return reject("SLH-DSA signature invalid");
    }
    check_nullifier(bundle)
}

/// Recompute the nullifier; run after the signature check, as V4 always has.
fn check_nullifier(bundle: &Bundle) -> VResult {
    let th = table_hash(bundle.version, &bundle.segments);
    let mut root_raw = [0u8; 32];
    root_raw.copy_from_slice(&hex::decode(&bundle.original_root).unwrap());
    let nf = hex::encode(nullifier(&root_raw, &th, &bundle.recipient_id));
    if nf != bundle.nullifier {
        return reject("nullifier mismatch");
    }
    Ok(())
}

/// Steps 1–3 and the signed payload of step 4, shared by every version.
/// `curve` is needed only for V3's Pedersen leaves. Returns the signed payload.
fn verify_table_and_fold(
    curve: Option<&Curve>,
    bundle: &Bundle,
    verify_fold: bool,
) -> Result<Vec<u8>, RejectReason> {
    let format = bundle.format.as_str();
    let n = bundle.segment_count;
    let v4 = bundle.version.is_blake3();
    // V3 roots and leaves are BN254 field elements (< r); V4 and V5 ones are
    // raw BLAKE3 outputs.
    let valid_root_or_leaf = |h: &str| {
        if v4 {
            valid_hex32(h)
        } else {
            valid_field_hex(h)
        }
    };

    // 1. Structural.
    if let Some((_, reason)) = REJECTED_FORMATS.iter().find(|(tag, _)| *tag == format) {
        return Err(RejectReason(reason));
    }
    if !FORMATS.contains(&format) {
        return Err(RejectReason("unknown format"));
    }
    if !(2..=MAX_REDACTION_SEGMENTS).contains(&n) {
        return Err(RejectReason("N out of [2, 2^16]"));
    }
    if bundle.segments.len() as u64 != n {
        return Err(RejectReason("segment_count != segments.len()"));
    }
    if !valid_root_or_leaf(&bundle.original_root) {
        return Err(RejectReason("non-canonical original_root"));
    }
    if !valid_recipient(&bundle.recipient_id) {
        return Err(RejectReason("non-canonical recipient_id"));
    }

    let ooxml = format == "ooxml-part";
    let dense_words = format == "xml-word";
    let mut prev: Option<u32> = None;
    for (i, s) in bundle.segments.iter().enumerate() {
        if let Some(p) = prev {
            if s.segment_id <= p {
                return Err(RejectReason("ids not strictly ascending"));
            }
        }
        prev = Some(s.segment_id);
        if ooxml
            && (s.segment_id as usize != i || s.label.as_deref().map(str::is_empty).unwrap_or(true))
        {
            return Err(RejectReason("ooxml-part requires dense 0..N-1 ids + label"));
        }
        if dense_words && s.segment_id as usize != i {
            return Err(RejectReason("xml-word requires dense 0..N-1 ids"));
        }
        if s.redacted {
            match s.leaf_hex.as_deref() {
                Some(h) if valid_root_or_leaf(h) => {}
                Some(_) => return Err(RejectReason("non-canonical leaf_hex")),
                None => return Err(RejectReason("redacted seg missing leaf_hex")),
            }
            if s.blinding_decimal.is_some() || s.blinding_hex.is_some() {
                return Err(RejectReason("redacted seg carries blinding"));
            }
        } else if v4 {
            match s.blinding_hex.as_deref() {
                Some(b) if valid_hex32(b) => {}
                Some(_) => return Err(RejectReason("non-canonical blinding_hex")),
                None => return Err(RejectReason("revealed seg missing blinding_hex")),
            }
            if s.blinding_decimal.is_some() {
                return Err(RejectReason("V4 seg carries blinding_decimal"));
            }
            if s.leaf_hex.is_some() {
                return Err(RejectReason("revealed seg carries leaf_hex"));
            }
        } else {
            match s.blinding_decimal.as_deref() {
                Some(b) if valid_blinding(b) => {}
                Some(_) => return Err(RejectReason("non-canonical blinding")),
                None => return Err(RejectReason("revealed seg missing blinding_decimal")),
            }
            if s.blinding_hex.is_some() {
                return Err(RejectReason("V3 seg carries blinding_hex"));
            }
            if s.leaf_hex.is_some() {
                return Err(RejectReason("revealed seg carries leaf_hex"));
            }
        }
    }

    // 2/3. Reconstruct + fold.
    if verify_fold {
        let artifact = match bundle.artifact_hex.as_deref() {
            Some(h) => hex::decode(h).map_err(|_| RejectReason("bad artifact_hex"))?,
            None => return Err(RejectReason("missing artifact_hex")),
        };
        let derived_spans = artifact_spans(format, &artifact, &bundle.segments)?;
        let by_id: BTreeMap<u32, ArtifactSpan> = derived_spans
            .into_iter()
            .map(|span| (span.segment_id, span))
            .collect();
        let mut leaves: Vec<Fr> = Vec::with_capacity(bundle.segments.len());
        let mut v4_leaves: Vec<[u8; 32]> = Vec::with_capacity(bundle.segments.len());
        for s in &bundle.segments {
            let span = by_id
                .get(&s.segment_id)
                .ok_or(RejectReason("bundle segment absent from artifact"))?;
            if s.artifact_offset != span.offset || s.artifact_length != span.length {
                return Err(RejectReason(
                    "bundle offset/length != artifact-derived span",
                ));
            }
            if format == "ooxml-part" && s.label.as_deref() != span.label.as_deref() {
                return Err(RejectReason("bundle label != artifact-derived label"));
            }
            let off = span.offset as usize;
            let len = span.length as usize;
            if off + len > artifact.len() {
                return Err(RejectReason("byte range outside artifact"));
            }
            let slice = &artifact[off..off + len];
            if s.redacted {
                validate_redacted_bytes(
                    format,
                    slice,
                    s.label.as_deref().unwrap_or(""),
                    span.kind.as_ref(),
                )?;
                let raw = hex32(s.leaf_hex.as_deref().unwrap())?;
                if v4 {
                    v4_leaves.push(raw);
                } else {
                    leaves.push(Fr::from_be_bytes_mod_order(&raw));
                }
            } else {
                let cb = revealed_content_bytes(
                    format,
                    slice,
                    s.label.as_deref().unwrap_or(""),
                    span.kind.as_ref(),
                )?;
                if v4 {
                    let blinding = hex32(s.blinding_hex.as_deref().unwrap())?;
                    v4_leaves.push(v4_revealed_leaf(s.segment_id, &cb, &blinding));
                    continue;
                }
                let content = content_scalar(s.segment_id, &cb);
                let blinding = parse_dec(s.blinding_decimal.as_deref().unwrap())
                    .ok_or(RejectReason("bad blinding"))?;
                // Range already enforced in the structural pass (valid_blinding);
                // re-assert as defence-in-depth before the Pedersen commit.
                if blinding >= bjj_l() {
                    return Err(RejectReason("blinding out of range"));
                }
                let curve = curve.ok_or(RejectReason("V3 bundle needs the Baby Jubjub curve"))?;
                leaves.push(redaction_leaf(curve, &content, &blinding));
            }
        }
        let root_hex = if v4 {
            hex::encode(v4_fold(&v4_leaves)?)
        } else {
            fr_to_hex(&variable_depth_fold(&leaves)?)
        };
        if root_hex != bundle.original_root {
            return Err(RejectReason("fold != original_root"));
        }
    }

    // 4. table_hash + the signed payload. The caller checks the signature,
    // then the nullifier.
    let th = table_hash(bundle.version, &bundle.segments);
    Ok(signing_payload(
        bundle.version,
        &bundle.original_root,
        format,
        n as u32,
        &bundle.recipient_id,
        &th,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    // `verify_strict` (an inherent method) replaced the sole non-test use of the
    // `Verifier` trait; the byte-dump self-check below still exercises the
    // permissive `.verify()`, so the trait import lives here in test scope to
    // avoid an unused-import warning in the non-test lib build. (issue L7)
    use ed25519_dalek::Verifier;
    use proptest::prelude::*;
    use serde_json::Value;

    fn load() -> Value {
        let raw = include_str!("../../test_vectors/redaction_vectors.json");
        serde_json::from_str(raw).expect("parse redaction_vectors.json")
    }

    fn textrun() -> Value {
        let raw = include_str!("../../test_vectors/redaction_textrun_vectors.json");
        serde_json::from_str(raw).expect("parse redaction_textrun_vectors.json")
    }

    fn xml_word_vectors() -> Value {
        let raw = include_str!("../../test_vectors/xml_word_vectors.json");
        serde_json::from_str(raw).expect("parse xml_word_vectors.json")
    }

    /// ADR-0048 step 7: the same pdf-textrun fixture, as the signed V4 bundles
    /// the shipping producer now mints.
    fn textrun_v4() -> Value {
        let raw = include_str!("../../test_vectors/redaction_textrun_v4_vectors.json");
        serde_json::from_str(raw).expect("parse redaction_textrun_v4_vectors.json")
    }

    fn xml_word_v4_vectors() -> Value {
        let raw = include_str!("../../test_vectors/xml_word_v4_vectors.json");
        serde_json::from_str(raw).expect("parse xml_word_v4_vectors.json")
    }

    /// The frozen V3 pdf-textrun fixture and the producer's V4 one. Every
    /// pdf-textrun check below runs over both, so a V4 regression in a
    /// format-specific rule cannot hide behind the V3 fixture.
    fn textrun_sets() -> [Value; 2] {
        [textrun(), textrun_v4()]
    }

    /// The frozen V3 xml-word fixture and the producer's V4 one.
    fn xml_word_sets() -> [Value; 2] {
        [xml_word_vectors(), xml_word_v4_vectors()]
    }

    fn textrun_ctx(d: &Value) -> Ctx {
        Ctx {
            curve: Curve::baby_jubjub(),
            vk: issuer(d),
        }
    }

    fn opt_str(v: &Value, k: &str) -> Option<String> {
        v.get(k).and_then(Value::as_str).map(str::to_string)
    }

    fn parse_segment(v: &Value) -> Segment {
        Segment {
            segment_id: v["segment_id"].as_u64().unwrap() as u32,
            redacted: v["redacted"].as_bool().unwrap(),
            artifact_offset: v
                .get("artifact_offset")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            artifact_length: v
                .get("artifact_length")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            label: opt_str(v, "label"),
            blinding_decimal: opt_str(v, "blinding_decimal"),
            blinding_hex: opt_str(v, "blinding_hex"),
            leaf_hex: opt_str(v, "leaf_hex"),
        }
    }

    /// A bundle states its version; one without a `version` field is a V3
    /// fixture from before ADR-0048 step 7.
    fn parse_bundle(v: &Value) -> Bundle {
        Bundle {
            version: match v.get("version").and_then(Value::as_u64) {
                Some(4) => BundleVersion::V4,
                Some(5) => BundleVersion::V5,
                _ => BundleVersion::V3,
            },
            original_root: v["original_root"].as_str().unwrap().to_string(),
            format: v["format"].as_str().unwrap().to_string(),
            segment_count: v["segment_count"].as_u64().unwrap(),
            recipient_id: v["recipient_id"].as_str().unwrap().to_string(),
            artifact_hex: opt_str(v, "artifact_hex"),
            segments: v["segments"]
                .as_array()
                .unwrap()
                .iter()
                .map(parse_segment)
                .collect(),
            nullifier: v
                .get("nullifier")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            signature_hex: v
                .get("signature_hex")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            slh_dsa: v.get("slh_dsa").map(|s| PqIssuerSignature {
                suite: s["suite"].as_str().unwrap().to_string(),
                key_id_hex: s["key_id_hex"].as_str().unwrap().to_string(),
                signature_hex: s["signature_hex"].as_str().unwrap().to_string(),
            }),
        }
    }

    fn issuer(v: &Value) -> VerifyingKey {
        let pk = hex::decode(v["issuer_ed25519_pubkey_hex"].as_str().unwrap()).unwrap();
        let arr: [u8; 32] = pk.try_into().unwrap();
        VerifyingKey::from_bytes(&arr).unwrap()
    }

    struct Ctx {
        curve: Curve,
        vk: VerifyingKey,
    }

    fn ctx(d: &Value) -> Ctx {
        // blind_secret_hex / content_hash_hex are carried in the vectors as
        // producer-side fixtures; the verifier does not consume them (revealed
        // leaves use the published blinding_decimal).
        Ctx {
            curve: Curve::baby_jubjub(),
            vk: issuer(d),
        }
    }

    fn verify(c: &Ctx, b: &Bundle, fold: bool) -> VResult {
        verify_bundle(&c.curve, b, &c.vk, fold)
    }

    fn text_bundle() -> (Ctx, Bundle) {
        let d = load();
        let c = ctx(&d);
        let b = parse_bundle(&d["format_bundles"]["text-line"]);
        (c, b)
    }

    fn pdf_bundle() -> (Ctx, Bundle) {
        let d = load();
        let c = ctx(&d);
        let b = parse_bundle(&d["format_bundles"]["pdf-object"]);
        (c, b)
    }

    fn ooxml_bundle() -> (Ctx, Bundle) {
        let d = load();
        let c = ctx(&d);
        let b = parse_bundle(&d["format_bundles"]["ooxml-part"]);
        (c, b)
    }

    /// Assert `verify` rejects `b` *for the expected reason*. A bare `.is_err()`
    /// also passes on an unrelated early failure (e.g. a parse error before the
    /// property under test is reached), so every call pins the specific
    /// `RejectReason` substring — mirroring the stricter `assert.throws(fn,
    /// /pattern/)` on the JavaScript side (`test_redaction.js`). (issue L8)
    fn must_reject(c: &Ctx, b: &Bundle, label: &str, expected: &str) {
        match verify(c, b, true) {
            Ok(()) => panic!("{label}: bundle unexpectedly verified"),
            Err(RejectReason(got)) => assert!(
                got.contains(expected),
                "{label}: expected rejection reason containing {expected:?}, got {got:?}"
            ),
        }
    }

    #[test]
    fn xml_word_scan_reserves_a_segment_for_the_skeleton() {
        let max_words = MAX_REDACTION_SEGMENTS as usize - 1;
        let mut doc = b"a ".repeat(max_words);
        assert_eq!(xml_word_ranges(&doc).unwrap().len(), max_words);

        doc.extend_from_slice(b"a<");
        assert_eq!(
            xml_word_ranges(&doc),
            Err(RejectReason("artifact segment count mismatch"))
        );
    }

    #[test]
    fn textrun_joins_tj_pieces_with_no_space() {
        // The verifier must derive the same one-word span the producer
        // committed, including the kerning gap, or the skeleton and leaf check
        // diverge only on this document shape.
        let c = b"BT [(Al) -15 (pha ) 30 (Meadow)] TJ ET";
        let words = tr_word_ranges(c);
        let slices: Vec<&[u8]> = words.iter().map(|&(s, e, _)| &c[s..e]).collect();
        assert_eq!(slices, vec![&b"Al) -15 (pha"[..], b"Meadow"]);
    }

    #[test]
    fn textrun_keeps_a_space_or_unsafe_gap_boundary() {
        let spaced = b"BT [(Al) -15 ( pha)] TJ ET";
        assert_eq!(tr_word_ranges(spaced).len(), 2);
        let unsafe_gap = b"BT [(Al) /X (pha)] TJ ET";
        assert_eq!(tr_word_ranges(unsafe_gap).len(), 2);
    }

    #[test]
    fn scheme_and_tags_pinned() {
        let d = load();
        assert_eq!(d["scheme"], "redaction-signed-merkle-adr0030-v3");
        assert_eq!(d["domain_tags"]["bundle"], "OLY:REDACTION_BUNDLE:V3");
        assert_eq!(d["domain_tags"]["table"], "OLY:REDACTION:TABLE:V3");
        assert_eq!(d["domain_tags"]["nullifier"], "OLY:REDACTION:NULLIFIER:V1");
        assert_eq!(d["domain_tags"]["blind"], "OLY:REDACTION:BLIND:V1");
        assert_eq!(
            d["max_redaction_segments"].as_u64().unwrap(),
            MAX_REDACTION_SEGMENTS
        );
    }

    /// Pin light-poseidon == circomlibjs/olympus by reproducing a fold vector root.
    #[test]
    fn poseidon_fold_parity_n2() {
        let d = load();
        let fv = &d["fold_vectors"]["n2"];
        let leaves: Vec<Fr> = fv["leaves_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| Fr::from_be_bytes_mod_order(&hex::decode(h.as_str().unwrap()).unwrap()))
            .collect();
        assert_eq!(
            fr_to_hex(&variable_depth_fold(&leaves).unwrap()),
            fv["root_hex"].as_str().unwrap()
        );
    }

    #[test]
    fn per_format_positive_bundles_verify() {
        let d = load();
        let c = ctx(&d);
        for fmt in ["pdf-object", "text-line", "pdf-xref-stream", "ooxml-part"] {
            let b = parse_bundle(&d["format_bundles"][fmt]);
            assert_eq!(verify(&c, &b, true), Ok(()), "format {fmt} must verify");
            // table_hash parity with the convenience field.
            let th = hex::encode(table_hash(BundleVersion::V3, &b.segments));
            assert_eq!(
                th,
                d["format_bundles"][fmt]["table_hash_hex"].as_str().unwrap()
            );
        }
    }

    /// `pdf-textrun` is accepted since RFC-0001 made its leaf set a partition of
    /// the artifact.
    ///
    /// It was refused before, and correctly: the format committed words alone, so
    /// every operator, coordinate, inter-word byte, and whole non-content object
    /// was covered by nothing — and refusing was the only available answer,
    /// because no verifier-side check can constrain bytes the commitment never
    /// covered. Skeleton and object leaves closed that; hex operands became word
    /// sources, closing an uncommitted channel for re-showing "redacted" text;
    /// and redacted words gained real spans carrying a destruction token, so the
    /// "were the bytes destroyed" check has something to inspect instead of the
    /// vacuous `artifact[0..0]` it used to get.
    #[test]
    fn pdf_textrun_bundle_verifies_end_to_end() {
        // The vectors come from the REAL producer (see
        // src-tauri/examples/gen_textrun_vectors.rs), so this is a genuine
        // cross-implementation check rather than this file agreeing with itself.
        for d in textrun_sets() {
            let c = textrun_ctx(&d);
            let b = parse_bundle(&d["bundle"]);
            verify(&c, &b, true).expect("a producer-generated pdf-textrun bundle verifies");
            // ...including the degenerate case where nothing was hidden, which is
            // where a container-leaf mistake shows up unmasked by redaction.
            let none = parse_bundle(&d["none_redacted_bundle"]);
            verify(&c, &none, true).expect("the none-redacted bundle verifies");
        }
    }

    /// Flip one byte inside the artifact and assert the bundle stops verifying.
    /// Flip one byte and assert the bundle is rejected FOR THE STATED REASON.
    ///
    /// A bare `is_err()` would pass just as happily on an unrelated early reject
    /// — the canonical-container check, obj/endobj framing, a hex-decode failure
    /// — so it could not distinguish "a leaf caught this" from "the parse fell
    /// over first". Leaf coverage is the exact property RFC-0001 added, so the
    /// tests have to name it.
    fn textrun_tamper(at: impl Fn(&[u8]) -> usize, expect: &str, why: &str) {
        for d in textrun_sets() {
            let c = textrun_ctx(&d);
            let mut b = parse_bundle(&d["bundle"]);
            let mut art = hex::decode(b.artifact_hex.as_ref().unwrap()).unwrap();
            let i = at(&art);
            art[i] ^= 0x01;
            b.artifact_hex = Some(hex::encode(&art));
            let got = verify(&c, &b, true).expect_err(why);
            assert_eq!(got.0, expect, "{why} (wrong rejection reason)");
        }
    }

    #[test]
    fn pdf_textrun_rejects_a_tampered_operator() {
        // The whole point of RFC-0001. Before it, everything that was not a word
        // was covered by no leaf, so an edit here was invisible to the verifier.
        textrun_tamper(
            |a| find_sub(a, b"Td").expect("the Td operator is in the artifact"),
            "fold != original_root",
            "a tampered content-stream operator must break a skeleton leaf",
        );
    }

    #[test]
    fn pdf_textrun_rejects_a_tampered_non_content_object() {
        // Images and fonts live in non-content objects. They used to survive into
        // the artifact verbatim while being covered by nothing.
        textrun_tamper(
            |a| find_sub(a, b"/MediaBox").expect("the page object is in the artifact") + 2,
            "fold != original_root",
            "a tampered non-content object must break its object leaf",
        );
    }

    #[test]
    fn pdf_textrun_rejects_a_revealed_word_that_changed() {
        textrun_tamper(
            |a| find_sub(a, b"public").expect("the revealed word is in the artifact"),
            "fold != original_root",
            "a tampered revealed word must break its own leaf",
        );
    }

    #[test]
    fn pdf_textrun_rejects_undestroyed_redacted_bytes() {
        // The redacted span must actually hold the destruction token. This is the
        // check that was vacuous before redacted segments had real spans.
        for d in textrun_sets() {
            let c = textrun_ctx(&d);
            let mut b = parse_bundle(&d["bundle"]);
            let mut art = hex::decode(b.artifact_hex.as_ref().unwrap()).unwrap();
            let at = find_sub(&art, REDACTED_WORD_TOKEN).expect("the token is in the artifact");
            // Same length, so every span still lines up — only the contents differ.
            art[at..at + REDACTED_WORD_TOKEN.len()].copy_from_slice(b"SECRETS!");
            b.artifact_hex = Some(hex::encode(&art));
            let got = verify(&c, &b, true)
                .expect_err("leftover plaintext in a redacted span must reject");
            assert_eq!(got.0, "redacted word bytes not destroyed");
        }
    }

    #[test]
    fn pdf_textrun_rejects_a_length_that_disagrees_with_its_payload() {
        // The `/Length` VALUE is elided from the skeleton, because it is not
        // invariant under redaction. That is only safe because the verifier
        // recomputes it. Elided and unchecked, this edit would keep every span,
        // object length, xref offset, and the fold valid — so the artifact would
        // verify while declaring a stream length that disagrees with what was
        // committed. Same digit count, so nothing else shifts.
        for d in textrun_sets() {
            let c = textrun_ctx(&d);
            let mut b = parse_bundle(&d["bundle"]);
            let mut art = hex::decode(b.artifact_hex.as_ref().unwrap()).unwrap();
            let key = find_sub(&art, b"/Length ").expect("a canonical /Length in the artifact");
            let digit = key + b"/Length ".len();
            // Bump the leading digit without changing how many there are.
            art[digit] = if art[digit] == b'9' {
                b'1'
            } else {
                art[digit] + 1
            };
            b.artifact_hex = Some(hex::encode(&art));
            let got = verify(&c, &b, true).expect_err("a mismatched /Length must reject");
            assert_eq!(got.0, "pdf-textrun /Length disagrees with payload");
        }
    }

    #[test]
    fn pdf_textrun_rejects_a_container_leaf_marked_redacted() {
        // A container leaf binds the document; hiding one would blank an object
        // and, for a skeleton, destroy the proof the container is intact. The
        // producer refuses to build this — do not take that on trust.
        for d in textrun_sets() {
            let c = textrun_ctx(&d);
            let mut b = parse_bundle(&d["bundle"]);
            let w = d["word_count"].as_u64().unwrap() as u32;
            let seg = b
                .segments
                .iter_mut()
                .find(|s| s.segment_id == w)
                .expect("first container segment");
            seg.redacted = true;
            seg.leaf_hex = Some("00".repeat(32));
            seg.blinding_decimal = None;
            seg.blinding_hex = None;
            let got = verify(&c, &b, true).expect_err("a redacted container leaf must be refused");
            assert_eq!(got.0, "pdf-textrun container leaf marked redacted");
        }
    }

    #[test]
    fn text_replay_uses_signed_group_geometry_and_covers_every_byte() {
        // A source block may contain multiple lines when an oversized text file
        // is grouped. Once the middle block is redacted, its many source lines
        // become one token; replaying the artifact's new line count would shift
        // every later boundary. Signed, gap-free geometry remains unambiguous.
        let artifact = b"a\nb\n[REDACTED]\nc\nd\n";
        let segments = vec![
            Segment {
                segment_id: 0,
                redacted: false,
                artifact_offset: 0,
                artifact_length: 4,
                label: None,
                blinding_decimal: Some("1".into()),
                blinding_hex: None,
                leaf_hex: None,
            },
            Segment {
                segment_id: 1,
                redacted: true,
                artifact_offset: 4,
                artifact_length: REDACTION_TEXT_TOKEN.len() as u64,
                label: None,
                blinding_decimal: None,
                blinding_hex: None,
                leaf_hex: Some("00".repeat(32)),
            },
            Segment {
                segment_id: 2,
                redacted: false,
                artifact_offset: (4 + REDACTION_TEXT_TOKEN.len()) as u64,
                artifact_length: 4,
                label: None,
                blinding_decimal: Some("1".into()),
                blinding_hex: None,
                leaf_hex: None,
            },
        ];
        let spans = text_line_spans(artifact, &segments).unwrap();
        assert_eq!(
            spans.iter().map(|s| s.length).collect::<Vec<_>>(),
            vec![4, 11, 4]
        );
        let hidden = [artifact.as_slice(), b"hidden"].concat();
        assert_eq!(
            text_line_spans(&hidden, &segments),
            Err(RejectReason("artifact bytes not fully covered"))
        );
        let token = &artifact[4..4 + REDACTION_TEXT_TOKEN.len()];
        assert_eq!(
            validate_redacted_bytes("text-line", token, "", None),
            Ok(())
        );
    }

    #[test]
    fn variable_depth_fold_roots() {
        let d = load();
        for key in ["n2", "n3"] {
            let fv = &d["fold_vectors"][key];
            let leaves: Vec<Fr> = fv["leaves_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| Fr::from_be_bytes_mod_order(&hex::decode(h.as_str().unwrap()).unwrap()))
                .collect();
            assert_eq!(leaves.len() as u64, fv["n"].as_u64().unwrap());
            assert_eq!(
                fr_to_hex(&variable_depth_fold(&leaves).unwrap()),
                fv["root_hex"].as_str().unwrap(),
                "{key}"
            );
        }
        // N=1024 fold == legacy fixed-1024 parity.
        let fv = &d["fold_vectors"]["n1024"];
        let leaves: Vec<Fr> = fv["leaves_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| Fr::from_be_bytes_mod_order(&hex::decode(h.as_str().unwrap()).unwrap()))
            .collect();
        assert_eq!(leaves.len(), 1024);
        let root = variable_depth_fold(&leaves).unwrap();
        assert_eq!(fr_to_hex(&root), fv["root_hex"].as_str().unwrap());
        assert_eq!(fv["root_hex"], fv["legacy_fixed_1024_root_hex"]);
        assert!(fv["parity"].as_bool().unwrap());
    }

    #[test]
    fn all_redacted_and_none_redacted_verify() {
        let d = load();
        let c = ctx(&d);
        assert_eq!(
            verify(&c, &parse_bundle(&d["all_redacted_bundle"]), true),
            Ok(())
        );
        assert_eq!(
            verify(&c, &parse_bundle(&d["none_redacted_bundle"]), true),
            Ok(())
        );
    }

    #[test]
    fn byte_dump_layout_selfcheck() {
        // The byte-dump is a pure BYTE-LAYOUT fixture (ADR-0030 §Security): a fixed
        // segment table → table_hash → signing payload → signature → nullifier. It
        // intentionally reuses the redaction.rs golden sample, which tags
        // `ooxml-part` with SPARSE ids (1, 4) — so it is NOT a structurally-valid
        // bundle and must NOT be run through full §3 verification. We self-check
        // only the byte layout (the same thing the JS verifier does for it).
        let d = load();
        let c = ctx(&d);
        let bd = &d["byte_dump"];
        let b = parse_bundle(bd);
        let th = table_hash(BundleVersion::V3, &b.segments);
        assert_eq!(
            hex::encode(th),
            bd["table_hash_hex"].as_str().unwrap(),
            "table_hash"
        );
        let payload = signing_payload(
            BundleVersion::V3,
            &b.original_root,
            &b.format,
            b.segment_count as u32,
            &b.recipient_id,
            &th,
        );
        assert_eq!(
            hex::encode(&payload),
            bd["signing_payload_hex"].as_str().unwrap(),
            "payload"
        );
        // Signature over the payload + recomputed nullifier.
        let sig_arr: [u8; 64] = hex::decode(&b.signature_hex).unwrap().try_into().unwrap();
        assert!(
            c.vk.verify(&payload, &Signature::from_bytes(&sig_arr))
                .is_ok(),
            "signature"
        );
        let mut root_raw = [0u8; 32];
        root_raw.copy_from_slice(&hex::decode(&b.original_root).unwrap());
        assert_eq!(
            hex::encode(nullifier(&root_raw, &th, &b.recipient_id)),
            b.nullifier,
            "nullifier"
        );
    }

    #[test]
    fn negative_count_bounds() {
        let d = load();
        let c = ctx(&d);
        // N=0
        let mut b = parse_bundle(&d["all_redacted_bundle"]);
        b.segment_count = 0;
        b.segments.clear();
        assert_eq!(verify(&c, &b, true), reject("N out of [2, 2^16]"));
        // N=1
        let mut b = parse_bundle(&d["all_redacted_bundle"]);
        b.segment_count = 1;
        b.segments.truncate(1);
        assert_eq!(verify(&c, &b, true), reject("N out of [2, 2^16]"));
        // over-cap: rejected on the declared count before allocating leaves.
        let over = d["negatives"]["over_cap_rejected"]["segment_count"]
            .as_u64()
            .unwrap();
        let mut b = parse_bundle(&d["all_redacted_bundle"]);
        b.segment_count = over;
        // do NOT materialise leaves
        assert_eq!(verify(&c, &b, true), reject("N out of [2, 2^16]"));
    }

    #[test]
    fn negative_flip_flag_rejects_undestroyed_bytes() {
        let d = load();
        let c = ctx(&d);
        let b = parse_bundle(&d["negatives"]["flip_flag_signature_fails"]["bundle"]);
        // Flipping segment 0 to "redacted" leaves its bytes in the artifact,
        // so the destruction check refuses the bundle before the stale
        // signature is reached. The JS verifier accepts either reason.
        must_reject(
            &c,
            &b,
            "flip_flag_signature_fails",
            "redacted text bytes not destroyed",
        );
    }

    #[test]
    fn negative_tampered_revealed_bytes() {
        let d = load();
        let c = ctx(&d);
        let b = parse_bundle(&d["negatives"]["tampered_revealed_bytes_fold_mismatch"]["bundle"]);
        assert_eq!(verify(&c, &b, true), reject("fold != original_root"));
    }

    #[test]
    fn negative_canonical_range() {
        let d = load();
        let c = ctx(&d);
        let cr = &d["negatives"]["canonical_range"];

        assert_eq!(
            verify(
                &c,
                &parse_bundle(&cr["recipient_id_equals_r_rejected"]["bundle"]),
                true
            ),
            reject("non-canonical recipient_id")
        );
        assert_eq!(
            verify(
                &c,
                &parse_bundle(&cr["recipient_id_equals_r_minus_1_accepted"]["bundle"]),
                true
            ),
            Ok(())
        );
        assert_eq!(
            verify(
                &c,
                &parse_bundle(&cr["blinding_equals_l_rejected"]["bundle"]),
                true
            ),
            reject("non-canonical blinding")
        );
        assert_eq!(
            verify(
                &c,
                &parse_bundle(&cr["blinding_equals_l_minus_1_accepted"]["bundle"]),
                true
            ),
            Ok(())
        );
        assert_eq!(
            verify(
                &c,
                &parse_bundle(&cr["leaf_hex_equals_r_rejected"]["bundle"]),
                true
            ),
            reject("non-canonical leaf_hex")
        );
        assert_eq!(
            verify(
                &c,
                &parse_bundle(&cr["leaf_hex_equals_r_minus_1_accepted"]["bundle"]),
                true
            ),
            Ok(())
        );
    }

    /// Defensive: the range validators must NOT mod-reduce — `r`/`l` themselves fail.
    #[test]
    fn range_validators_do_not_reduce() {
        let r = bn254_r();
        let l = bjj_l();
        assert!(!valid_recipient(&r.to_string()));
        assert!(valid_recipient(&(&r - 1u32).to_string()));
        assert!(!valid_blinding(&l.to_string()));
        assert!(valid_blinding(&(&l - 1u32).to_string()));
        assert!(!valid_field_hex(&hex::encode(biguint_to_be32(&r))));
        assert!(valid_field_hex(&hex::encode(biguint_to_be32(&(&r - 1u32)))));
    }

    #[test]
    fn adversarial_segment_table_mutations_reject() {
        let (c, base) = text_bundle();

        // Swapping two whole segments (id included) makes the ids non-monotonic.
        let mut swapped = base.clone();
        swapped.segments.swap(0, 1);
        must_reject(
            &c,
            &swapped,
            "swapped segments",
            "ids not strictly ascending",
        );

        let mut duplicate = base.clone();
        duplicate.segments[1].segment_id = duplicate.segments[0].segment_id;
        must_reject(
            &c,
            &duplicate,
            "duplicate segment ids",
            "ids not strictly ascending",
        );

        // Rewriting a redacted leaf to a different value breaks the signed fold.
        let mut duplicate_leaf = base.clone();
        duplicate_leaf.segments[1].leaf_hex = Some("00".repeat(32));
        must_reject(
            &c,
            &duplicate_leaf,
            "duplicate/mutated redacted leaf",
            "fold != original_root",
        );

        // Offset/length/overlap all break the gap-free, exact-coverage partition.
        let mut offset = base.clone();
        offset.segments[0].artifact_offset += 1;
        must_reject(
            &c,
            &offset,
            "offset manipulation",
            "artifact bytes not fully covered",
        );

        let mut length = base.clone();
        length.segments[0].artifact_length -= 1;
        must_reject(
            &c,
            &length,
            "length manipulation",
            "artifact bytes not fully covered",
        );

        let mut overlap = base.clone();
        overlap.segments[1].artifact_offset = 0;
        must_reject(
            &c,
            &overlap,
            "overlapping segments",
            "artifact bytes not fully covered",
        );

        // A duplicated trailing segment repeats an id, so ids stop ascending.
        let mut inserted = base.clone();
        inserted.segment_count += 1;
        inserted.segments.push(inserted.segments[1].clone());
        must_reject(
            &c,
            &inserted,
            "segment insertion",
            "ids not strictly ascending",
        );

        // Truncating the 2-segment bundle drops N below the [2, 2^16] floor.
        let mut deleted = base.clone();
        deleted.segment_count -= 1;
        deleted.segments.pop();
        must_reject(
            &c,
            &deleted,
            "segment deletion / bundle truncation",
            "N out of [2, 2^16]",
        );
    }

    #[test]
    fn adversarial_artifact_and_parser_mutations_reject() {
        let (c, base) = text_bundle();

        let mut hidden = base.clone();
        let mut artifact = hex::decode(hidden.artifact_hex.as_deref().unwrap()).unwrap();
        artifact.extend_from_slice(b"hidden\n");
        hidden.artifact_hex = Some(hex::encode(artifact));
        must_reject(
            &c,
            &hidden,
            "hidden bytes",
            "artifact bytes not fully covered",
        );

        let mut malformed = base.clone();
        malformed.artifact_hex = Some("zz".to_string());
        must_reject(&c, &malformed, "malformed artifact", "bad artifact_hex");

        // A text bundle re-tagged as PDF fails to parse as a PDF cross-ref table.
        let mut parser_substitution = base.clone();
        parser_substitution.format = "pdf-object".to_string();
        must_reject(
            &c,
            &parser_substitution,
            "parser substitution",
            "pdf startxref missing",
        );

        // Recipient is bound by the signed payload, so a replay fails the signature.
        let mut replay = base.clone();
        replay.recipient_id = "99999".to_string();
        must_reject(
            &c,
            &replay,
            "signature replay across recipient",
            "Ed25519 signature invalid",
        );

        let mut downgrade = base.clone();
        downgrade.format = "text-line-v2".to_string();
        must_reject(
            &c,
            &downgrade,
            "protocol/format downgrade",
            "unknown format",
        );

        let (pc, pdf) = pdf_bundle();
        let mut pdf_hidden = pdf.clone();
        let mut pdf_artifact = hex::decode(pdf_hidden.artifact_hex.as_deref().unwrap()).unwrap();
        pdf_artifact.extend_from_slice(b"not-whitespace-after-eof");
        pdf_hidden.artifact_hex = Some(hex::encode(pdf_artifact));
        must_reject(
            &pc,
            &pdf_hidden,
            "pdf hidden bytes after EOF",
            "hidden bytes after pdf EOF",
        );

        let mut pdf_trailer = pdf.clone();
        let mut pdf_artifact = hex::decode(pdf_trailer.artifact_hex.as_deref().unwrap()).unwrap();
        let root = find_sub(&pdf_artifact, b"/Root 1 0 R").expect("pdf trailer root");
        pdf_artifact[root + b"/Root ".len()] ^= 0x01;
        pdf_trailer.artifact_hex = Some(hex::encode(pdf_artifact));
        must_reject(
            &pc,
            &pdf_trailer,
            "pdf trailer mutation",
            "pdf root is not an active object",
        );

        let (oc, ooxml) = ooxml_bundle();
        let mut label = ooxml.clone();
        label.segments[0].label = Some("word/document.xml".to_string());
        must_reject(
            &oc,
            &label,
            "inconsistent ooxml label",
            "bundle label != artifact-derived label",
        );

        let mut ooxml_central = ooxml.clone();
        let mut ooxml_artifact =
            hex::decode(ooxml_central.artifact_hex.as_deref().unwrap()).unwrap();
        let central = find_sub(&ooxml_artifact, ZIP_CENTRAL).expect("ooxml central directory");
        ooxml_artifact[central + 16] ^= 0x01;
        ooxml_central.artifact_hex = Some(hex::encode(ooxml_artifact));
        must_reject(
            &oc,
            &ooxml_central,
            "ooxml central directory mutation",
            "non-canonical ooxml zip entry",
        );

        let mut ooxml_hidden = ooxml.clone();
        let mut ooxml_artifact =
            hex::decode(ooxml_hidden.artifact_hex.as_deref().unwrap()).unwrap();
        ooxml_artifact.extend_from_slice(b"hidden-after-eocd");
        ooxml_hidden.artifact_hex = Some(hex::encode(ooxml_artifact));
        must_reject(
            &oc,
            &ooxml_hidden,
            "ooxml hidden bytes after EOCD",
            "hidden bytes after ooxml EOCD",
        );
    }

    // ── RFC-0002: xml-word arm ───────────────────────────────────────────────

    fn xml_word_ctx(d: &Value) -> Ctx {
        Ctx {
            curve: Curve::baby_jubjub(),
            vk: issuer(d),
        }
    }

    /// Pin the tokenizer against the producer's golden spans and skeleton
    /// preimages. Every case in the file is covered, including the control cases
    /// (BOM, NBSP is not a separator, `<` in quotes, DOCTYPE subsets).
    #[test]
    fn xml_word_tokenizer_parity_with_producer_vectors() {
        for d in xml_word_sets() {
            let cases = d["cases"].as_array().expect("cases[]");
            assert!(!cases.is_empty());
            for case in cases {
                let name = case["name"].as_str().unwrap();
                let doc = case["doc"].as_str().unwrap().as_bytes();
                let words = xml_word_ranges(doc).unwrap_or_else(|err| {
                    panic!("{name}: tokenizer must parse the fixture: {err:?}")
                });
                let golden = case["words"].as_array().unwrap();
                assert_eq!(words.len(), golden.len(), "{name}: word count");
                for (i, (w, g)) in words.iter().zip(golden).enumerate() {
                    assert_eq!(
                        w.0,
                        g["start"].as_u64().unwrap() as usize,
                        "{name}: word {i} start"
                    );
                    assert_eq!(
                        w.1,
                        g["end"].as_u64().unwrap() as usize,
                        "{name}: word {i} end"
                    );
                }
                if let Some(hex_pre) = case["skeleton_preimage_hex"].as_str() {
                    assert_eq!(
                        hex::encode(xml_skeleton_preimage(doc, &words)),
                        hex_pre,
                        "{name}: skeleton preimage"
                    );
                }
            }
        }
    }

    /// Every signed bundle in the file was built by the real producer's
    /// segmenter and signer. Verifying it end-to-end here proves the tokenizer,
    /// the span table, the skeleton preimage, the fold and the signature agree
    /// across implementations rather than this file agreeing with itself.
    #[test]
    fn xml_word_bundles_verify_end_to_end() {
        for d in xml_word_sets() {
            let c = xml_word_ctx(&d);
            let mut verified = 0usize;
            for case in d["cases"].as_array().unwrap() {
                let Some(bundle) = case.get("bundle").filter(|v| v.is_object()) else {
                    continue;
                };
                let b = parse_bundle(bundle);
                verify(&c, &b, true)
                    .unwrap_or_else(|e| panic!("case {}: {e:?}", case["name"].as_str().unwrap()));
                verified += 1;
            }
            assert!(verified >= 2, "vectors must carry signed bundles");
        }
    }

    #[test]
    fn xml_word_rejects_tampered_artifacts_for_the_right_reason() {
        for d in xml_word_sets() {
            let c = xml_word_ctx(&d);
            let neg = &d["negatives"];
            must_reject(
                &c,
                &parse_bundle(&neg["tampered_markup_bundle"]),
                "tampered markup",
                "fold != original_root",
            );
            must_reject(
                &c,
                &parse_bundle(&neg["skeleton_redacted_bundle"]),
                "skeleton redacted",
                "xml-word skeleton leaf marked redacted",
            );
        }
    }

    #[test]
    fn xml_word_rejects_an_undestroyed_redacted_word() {
        for d in xml_word_sets() {
            let c = xml_word_ctx(&d);
            let mut b = parse_bundle(&d["cases"][0]["bundle"]);
            let mut artifact = hex::decode(b.artifact_hex.as_deref().unwrap()).unwrap();
            let redacted = b
                .segments
                .iter()
                .find(|s| s.redacted)
                .expect("the fixture redacts a word");
            let off = redacted.artifact_offset as usize;
            let len = redacted.artifact_length as usize;
            assert_eq!(len, REDACTED_XML_WORD_TOKEN.len());
            artifact[off..off + len].copy_from_slice(b"SECRET!!");
            b.artifact_hex = Some(hex::encode(&artifact));
            let got = verify(&c, &b, true).expect_err("plaintext over the token must reject");
            assert_eq!(got.0, "redacted xml word bytes not destroyed");
        }
    }

    #[test]
    fn xml_word_rejects_a_bundle_span_that_disagrees_with_the_artifact() {
        for d in xml_word_sets() {
            let c = xml_word_ctx(&d);
            let mut b = parse_bundle(&d["cases"][0]["bundle"]);
            b.segments[0].artifact_offset += 1;
            must_reject(
                &c,
                &b,
                "shifted word span",
                "bundle offset/length != artifact-derived span",
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]
        #[test]
        fn mutated_text_bundle_never_verifies(kind in 0u8..8, byte_idx in 0usize..16) {
            let (c, mut b) = text_bundle();
            match kind {
                0 => b.segments[0].artifact_offset = b.segments[0].artifact_offset.saturating_add(1),
                1 => b.segments[0].artifact_length = b.segments[0].artifact_length.saturating_sub(1),
                2 => b.segments[0].blinding_decimal = Some("0".to_string()),
                3 => b.segments.swap(0, 1),
                4 => b.recipient_id = "42".to_string(),
                5 => b.format = "pdf-object".to_string(),
                6 => {
                    let mut artifact = hex::decode(b.artifact_hex.as_deref().unwrap()).unwrap();
                    let idx = byte_idx % artifact.len();
                    artifact[idx] ^= 0x01;
                    b.artifact_hex = Some(hex::encode(artifact));
                }
                _ => {
                    b.segments[1].leaf_hex = Some("01".repeat(32));
                }
            }
            // Reject for a reason in this mutation's legitimate set — not a bare
            // `is_err()`, which would also pass on an unrelated early failure. A
            // random artifact byte-flip (kind 6) breaks either the fold or a
            // redacted-token destruction check depending on which byte moved, so it
            // admits two reasons; every other kind is single-valued.
            let allowed: &[&str] = match kind {
                0 | 1 => &["artifact bytes not fully covered"],
                2 => &["fold != original_root"],
                3 => &["ids not strictly ascending"],
                4 => &["Ed25519 signature invalid"],
                5 => &["pdf startxref missing"],
                6 => &["fold != original_root", "redacted text bytes not destroyed"],
                _ => &["fold != original_root"],
            };
            match verify(&c, &b, true) {
                Ok(()) => prop_assert!(false, "kind {kind} unexpectedly verified"),
                Err(RejectReason(got)) => prop_assert!(
                    allowed.iter().any(|a| got.contains(a)),
                    "kind {kind} (byte_idx {byte_idx}): reason {got:?} not in {allowed:?}"
                ),
            }
        }
    }

    // ── V4 (ADR-0048 step 7) ────────────────────────────────────────────────

    fn v4_vectors() -> Value {
        let raw = include_str!("../../test_vectors/redaction_v4_vectors.json");
        serde_json::from_str(raw).expect("parse redaction_v4_vectors.json")
    }

    fn h32(v: &Value) -> [u8; 32] {
        hex32(v.as_str().unwrap()).unwrap()
    }

    /// The shared V4 vectors (`olympus_crypto::redaction_v4`): every opening
    /// leaf, fold root, table digest and signed payload reproduces here.
    #[test]
    fn v4_shared_vectors_reproduce() {
        let v = v4_vectors();
        for o in v["openings"].as_array().unwrap() {
            let id = o["segment_id"].as_u64().unwrap() as u32;
            let body = hex::decode(o["bytes_hex"].as_str().unwrap()).unwrap();
            assert_eq!(
                v4_revealed_leaf(id, &body, &h32(&o["blinding"])),
                h32(&o["leaf"]),
                "opening {id}"
            );
        }
        for f in v["folds"].as_array().unwrap() {
            let leaves: Vec<[u8; 32]> = f["leaves"].as_array().unwrap().iter().map(h32).collect();
            assert_eq!(
                v4_fold(&leaves).unwrap(),
                h32(&f["root"]),
                "fold {}",
                f["n"]
            );
        }
        for b in v["bundles"].as_array().unwrap() {
            let segments: Vec<Segment> = b["segments"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| Segment {
                    segment_id: s["segment_id"].as_u64().unwrap() as u32,
                    redacted: s["redacted"].as_bool().unwrap(),
                    artifact_offset: s["artifact_offset"].as_u64().unwrap(),
                    artifact_length: s["artifact_length"].as_u64().unwrap(),
                    label: None,
                    blinding_decimal: None,
                    blinding_hex: opt_str(s, "blinding"),
                    leaf_hex: opt_str(s, "leaf"),
                })
                .collect();
            let th = table_hash(BundleVersion::V4, &segments);
            assert_eq!(th, h32(&b["table_hash"]), "{}", b["note"]);
            let payload = signing_payload(
                BundleVersion::V4,
                b["original_root"].as_str().unwrap(),
                b["format"].as_str().unwrap(),
                segments.len() as u32,
                b["recipient_id"].as_str().unwrap(),
                &th,
            );
            assert_eq!(
                hex::encode(payload),
                b["signing_message_hex"].as_str().unwrap(),
                "{}",
                b["note"]
            );
            let root = h32(&b["original_root"]);
            assert_eq!(
                hex::encode(nullifier(&root, &th, b["recipient_id"].as_str().unwrap())),
                b["nullifier"].as_str().unwrap(),
                "{}",
                b["note"]
            );
        }
    }

    /// Re-commit a V3 format bundle's artifact under V4 and sign it with a
    /// test key, so every format's span and `content_bytes` rule runs through
    /// the V4 path against a real artifact.
    fn v4_from_v3(v3: &Bundle, sk: &ed25519_dalek::SigningKey) -> Bundle {
        use ed25519_dalek::Signer;
        let artifact = hex::decode(v3.artifact_hex.as_deref().unwrap()).unwrap();
        let spans = artifact_spans(&v3.format, &artifact, &v3.segments).unwrap();
        let mut b = v3.clone();
        b.version = BundleVersion::V4;
        let mut leaves = Vec::new();
        for (s, span) in b.segments.iter_mut().zip(&spans) {
            assert_eq!(s.segment_id, span.segment_id);
            if s.redacted {
                let leaf = *blake3::hash(&s.segment_id.to_be_bytes()).as_bytes();
                s.leaf_hex = Some(hex::encode(leaf));
                leaves.push(leaf);
            } else {
                let slice = &artifact[span.offset as usize..(span.offset + span.length) as usize];
                let cb = revealed_content_bytes(
                    &b.format,
                    slice,
                    s.label.as_deref().unwrap_or(""),
                    span.kind.as_ref(),
                )
                .unwrap();
                let blinding =
                    *blake3::hash(&[s.segment_id.to_le_bytes(), [7; 4]].concat()).as_bytes();
                s.blinding_decimal = None;
                s.blinding_hex = Some(hex::encode(blinding));
                leaves.push(v4_revealed_leaf(s.segment_id, &cb, &blinding));
            }
        }
        let root = v4_fold(&leaves).unwrap();
        b.original_root = hex::encode(root);
        let th = table_hash(BundleVersion::V4, &b.segments);
        let payload = signing_payload(
            BundleVersion::V4,
            &b.original_root,
            &b.format,
            b.segment_count as u32,
            &b.recipient_id,
            &th,
        );
        b.signature_hex = hex::encode(sk.sign(&payload).to_bytes());
        b.nullifier = hex::encode(nullifier(&root, &th, &b.recipient_id));
        b
    }

    fn v4_format_bundles() -> (Ctx, Vec<Bundle>) {
        let d = load();
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]);
        let c = Ctx {
            curve: Curve::baby_jubjub(),
            vk: sk.verifying_key(),
        };
        // The four byte-span formats come from the shared V3 vectors; the two
        // word formats come from their producer-generated files.
        let tr = textrun();
        let xw = xml_word_vectors();
        let sources = ["pdf-object", "pdf-xref-stream", "ooxml-part", "text-line"]
            .iter()
            .map(|f| &d["format_bundles"][*f])
            .chain([&tr["bundle"], &xw["cases"][0]["bundle"]]);
        let bundles = sources.map(|v| v4_from_v3(&parse_bundle(v), &sk)).collect();
        (c, bundles)
    }

    #[test]
    fn v4_every_format_verifies() {
        let (c, bundles) = v4_format_bundles();
        assert_eq!(bundles.len(), 6);
        for b in &bundles {
            assert_eq!(verify(&c, b, true), Ok(()), "{}", b.format);
        }
    }

    #[test]
    fn v4_rejects_tampering_and_mixed_versions() {
        let (c, bundles) = v4_format_bundles();
        let b = bundles.iter().find(|b| b.format == "text-line").unwrap();
        let revealed = b.segments.iter().position(|s| !s.redacted).unwrap();
        let hidden = b.segments.iter().position(|s| s.redacted).unwrap();

        let mut wrong_blinding = b.clone();
        wrong_blinding.segments[revealed].blinding_hex = Some(hex::encode([0u8; 32]));
        assert_eq!(
            verify(&c, &wrong_blinding, true),
            Err(RejectReason("fold != original_root"))
        );

        let mut wrong_leaf = b.clone();
        wrong_leaf.segments[hidden].leaf_hex = Some(hex::encode([1u8; 32]));
        assert_eq!(
            verify(&c, &wrong_leaf, true),
            Err(RejectReason("fold != original_root"))
        );

        let mut decimal = b.clone();
        decimal.segments[revealed].blinding_decimal = Some("1".into());
        assert_eq!(
            verify(&c, &decimal, true),
            Err(RejectReason("V4 seg carries blinding_decimal"))
        );

        let mut upper = b.clone();
        upper.segments[revealed].blinding_hex = Some("A".repeat(64));
        assert_eq!(
            verify(&c, &upper, true),
            Err(RejectReason("non-canonical blinding_hex"))
        );

        let mut missing = b.clone();
        missing.segments[revealed].blinding_hex = None;
        assert_eq!(
            verify(&c, &missing, true),
            Err(RejectReason("revealed seg missing blinding_hex"))
        );

        // A V4 bundle presented as V3 fails before any signature check: its
        // revealed rows carry no decimal blinding.
        let mut as_v3 = b.clone();
        as_v3.version = BundleVersion::V3;
        assert_eq!(
            verify(&c, &as_v3, true),
            Err(RejectReason("revealed seg missing blinding_decimal"))
        );

        // The signature binds the V4 domain: a V3 payload signature fails.
        let mut v3_sig = b.clone();
        let th = table_hash(BundleVersion::V3, &b.segments);
        let payload = signing_payload(
            BundleVersion::V3,
            &b.original_root,
            &b.format,
            b.segment_count as u32,
            &b.recipient_id,
            &th,
        );
        use ed25519_dalek::Signer;
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]);
        v3_sig.signature_hex = hex::encode(sk.sign(&payload).to_bytes());
        assert_eq!(
            verify(&c, &v3_sig, true),
            Err(RejectReason("Ed25519 signature invalid"))
        );
    }

    /// A V3 row that carries a hex blinding is refused.
    #[test]
    fn v3_rejects_blinding_hex() {
        let (c, mut b) = text_bundle();
        let revealed = b.segments.iter().position(|s| !s.redacted).unwrap();
        b.segments[revealed].blinding_hex = Some(hex::encode([0u8; 32]));
        assert_eq!(
            verify(&c, &b, true),
            Err(RejectReason("V3 seg carries blinding_hex"))
        );
    }

    // ── V5 (ADR-0048 step 5) ─────────────────────────────────────────────────

    fn v5_vectors() -> Value {
        let raw = include_str!("../../test_vectors/redaction_v5_bundle_vectors.json");
        serde_json::from_str(raw).expect("parse redaction_v5_bundle_vectors.json")
    }

    fn v5_pin(d: &Value) -> [u8; slh_dsa::PUBLIC_KEY_LEN] {
        hex::decode(d["issuer_public_key_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn v5_cases() -> (Vec<[u8; slh_dsa::PUBLIC_KEY_LEN]>, Vec<Bundle>) {
        let d = v5_vectors();
        let pin = v5_pin(&d);
        assert_eq!(
            hex::encode(redaction_pq_key_id(&pin)),
            d["issuer_key_id_hex"].as_str().unwrap()
        );
        let bundles = d["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| parse_bundle(&c["bundle"]))
            .collect();
        (vec![pin], bundles)
    }

    #[test]
    fn v5_vectors_verify_with_the_pinned_key() {
        let d = v5_vectors();
        let (pins, bundles) = v5_cases();
        let mut names: Vec<&str> = d["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        names.sort_unstable();
        let mut formats = FORMATS.to_vec();
        formats.sort_unstable();
        // ADR-0048 step 8: every format the producer mints has a V5 case.
        assert_eq!(names, formats);
        for (case, b) in d["cases"].as_array().unwrap().iter().zip(&bundles) {
            assert_eq!(b.version, BundleVersion::V5);
            assert_eq!(verify_bundle_v5(b, &pins, true), Ok(()), "{}", case["name"]);
            // V5 keeps V4's table hash and changes only the payload domain.
            let th = table_hash(BundleVersion::V5, &b.segments);
            assert_eq!(hex::encode(th), case["table_hash_hex"].as_str().unwrap());
            assert_eq!(th, table_hash(BundleVersion::V4, &b.segments));
            let payload = signing_payload(
                BundleVersion::V5,
                &b.original_root,
                &b.format,
                b.segment_count as u32,
                &b.recipient_id,
                &th,
            );
            assert_eq!(hex::encode(payload), case["payload_hex"].as_str().unwrap());
        }
    }

    #[test]
    fn v5_rejects_unpinned_keys_and_other_entry_points() {
        let (pins, bundles) = v5_cases();
        let b = &bundles[0];
        assert_eq!(
            verify_bundle_v5(b, &[], true),
            Err(RejectReason("slh_dsa key_id not pinned"))
        );
        let mut other = pins[0];
        other[63] ^= 1;
        assert_eq!(
            verify_bundle_v5(b, &[other], true),
            Err(RejectReason("slh_dsa key_id not pinned"))
        );
        // The Ed25519 entry point refuses V5, and V5 refuses V4.
        let vk = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        assert_eq!(
            verify_bundle(&Curve::baby_jubjub(), b, &vk, true),
            Err(RejectReason("V5 bundle needs pinned SLH-DSA keys"))
        );
        let mut as_v4 = b.clone();
        as_v4.version = BundleVersion::V4;
        assert_eq!(
            verify_bundle_v5(&as_v4, &pins, true),
            Err(RejectReason("not a V5 bundle"))
        );
    }

    #[test]
    fn v5_signature_binds_the_table_and_the_domain() {
        let (pins, bundles) = v5_cases();
        let b = &bundles[1];

        // A flipped partition flag changes the table hash; the artifact fold
        // catches it first, so check the signature alone with the fold off.
        let mut flipped = b.clone();
        let i = flipped.segments.iter().position(|s| !s.redacted).unwrap();
        flipped.segments[i].redacted = true;
        flipped.segments[i].leaf_hex = flipped.segments[i].blinding_hex.take();
        assert_eq!(
            verify_bundle_v5(&flipped, &pins, false),
            Err(RejectReason("SLH-DSA signature invalid"))
        );

        let mut tampered = b.clone();
        tampered.nullifier = "0".repeat(64);
        assert_eq!(
            verify_bundle_v5(&tampered, &pins, true),
            Err(RejectReason("nullifier mismatch"))
        );
    }

    #[test]
    fn v5_rejects_malformed_signature_blocks() {
        let (pins, bundles) = v5_cases();
        let b = &bundles[1];

        let mut missing = b.clone();
        missing.slh_dsa = None;
        assert_eq!(
            verify_bundle_v5(&missing, &pins, true),
            Err(RejectReason("V5 bundle missing slh_dsa"))
        );

        let mut both = b.clone();
        both.signature_hex = "00".repeat(64);
        assert_eq!(
            verify_bundle_v5(&both, &pins, true),
            Err(RejectReason("V5 bundle carries an Ed25519 signature_hex"))
        );

        let mut suite = b.clone();
        suite.slh_dsa.as_mut().unwrap().suite = "ed25519".into();
        assert_eq!(
            verify_bundle_v5(&suite, &pins, true),
            Err(RejectReason("unsupported slh_dsa suite"))
        );

        let mut key_id = b.clone();
        let k = &mut key_id.slh_dsa.as_mut().unwrap().key_id_hex;
        *k = k.to_uppercase();
        assert_eq!(
            verify_bundle_v5(&key_id, &pins, true),
            Err(RejectReason("non-canonical slh_dsa key_id_hex"))
        );

        let mut short = b.clone();
        short.slh_dsa.as_mut().unwrap().signature_hex.truncate(128);
        assert_eq!(
            verify_bundle_v5(&short, &pins, true),
            Err(RejectReason("non-canonical slh_dsa signature_hex"))
        );
    }
}
