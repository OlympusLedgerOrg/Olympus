// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `GET /monitor/checkpoint-authorities` — publish this node's Baby Jubjub
//! **`CheckpointAuthority`** trusted-issuer entries, role-scoped and with
//! their validity windows (ADR-0045 step 4).
//!
//! # Why this exists
//!
//! ADR-0045 retires the `document_existence` Groth16 circuit: an auditor is
//! meant to fold the depth-20 Poseidon path from
//! `GET /monitor/proof/{content_hash}`, derive the index from the path bits,
//! and check the Baby Jubjub `snapshot_sig` **itself** — rather than ask this
//! server for a verdict. That witness endpoint returns every field needed to
//! do so plus a `serverReportsValid` boolean, but it does **not** return the
//! key it verified under, so a browser had no way to obtain the trust anchor
//! and necessarily fell back to `POST /ingest/proofs/verify`, where the anchor
//! is server-side and implicit. This endpoint closes exactly that gap, once
//! and pinnably — `/monitor/proof/{content_hash}` is deliberately **not**
//! widened to carry the key per proof.
//!
//! # Trust note: a key served by the audited node is a convenience, not
//! # independent assurance
//!
//! Exactly the caveat on `GET /redaction/issuer-key` (`api::redaction::issuer_key`),
//! which this endpoint is the ledger-snapshot equivalent of. The entries below
//! are *self-reported by the very node whose output is being audited*: a node
//! that wanted to pass off a forged snapshot could serve the forging key here
//! and the fold would check out. It is a convenience anchor for auditing an
//! instance's own output, and it lets the UI pre-fill the field instead of
//! demanding manual hex entry — but an auditor verifying a snapshot from an
//! untrusted source MUST still obtain the authority key out-of-band, and any
//! consumer MUST keep the anchor overridable and mark it as autofilled (see
//! `app/public-ui/src/hooks/useRedactionAudit.ts`'s `issuerKeyAutofilled` for
//! the established pattern).
//!
//! # Why role-scoped entries with windows, and not a bare hex key pair
//!
//! `api::monitor::proof` filters the shared trusted-issuer set to
//! [`TrustRole::CheckpointAuthority`] and window-checks each candidate with
//! [`TrustedIssuer::covers`] against the witness's own authenticated
//! `signed_at_unix`. Serving bare coordinates would silently drop both halves
//! of that policy: an offline verifier would lose the window check, and key
//! rotation (`docs/key-rotation.md`) would quietly break offline verification
//! as soon as a retired key's window mattered. So the entries carry their role
//! and their windows, and a consumer is expected to apply the same two filters.
//!
//! Retired and expired entries are therefore **served, carrying their
//! windows** rather than dropped: dropping them is what would break
//! verification of older snapshots, which is the whole reason the windows
//! exist. [`CheckpointAuthorityEntry::valid_until`] in the past is the marking.
//!
//! # Window semantics: INCLUSIVE, deliberately not ADR-0041's
//!
//! This endpoint serves the coordinates as [`CheckpointAuthorityPubKey`] —
//! 64-char lowercase hex of the canonical 32-byte big-endian coordinate, the
//! same encoding `zk::chunk::fr_to_hex` and the snapshot witness's own root
//! fields use — and deliberately does **not** reuse ADR-0041's trust-list
//! wire types, because they cannot faithfully carry what
//! `api::monitor::proof` actually enforces:
//!
//! 1. **Bound inclusivity differs.** ADR-0041 windows are half-open
//!    (`valid_from <= at < valid_until`, see `trust::resolver`);
//!    [`TrustedIssuer::covers`] — the function the proof endpoint calls — is
//!    **closed** (`valid_from <= at <= valid_until`). Dressing a `covers`
//!    window in ADR-0041 clothing would hand an offline verifier an
//!    off-by-one at the boundary: a snapshot signed at exactly `valid_until`
//!    is accepted here and would be rejected there, i.e. the offline verifier
//!    would disagree with the server in precisely the case the window is
//!    there to adjudicate. The response states the convention inline
//!    ([`CheckpointAuthoritiesResponse::window_bounds`]) so no consumer has
//!    to guess it.
//! 2. **Unbounded windows have no ADR-0041 representation.** Both bounds are
//!    mandatory `i64` there, while `TrustedIssuer` carries `Option<i64>` and
//!    the bootstrap-minted primary is precisely the unbounded case
//!    (`api::trusted_issuers::load_trusted_issuers`). There is no sentinel
//!    that means "unbounded" without inventing one, so these fields stay
//!    nullable.
//!
//! The key type is a further mismatch: since ADR-0041 amendment 1 a
//! trust-list entry carries an SLH-DSA public key, not Baby Jubjub
//! coordinates, and a trust-list snapshot is *signed*, with a sequence,
//! digest, activation time, rotation policies and recovery keys.
//! `state.bjj_trusted_issuers` is none of those things, and serving it in
//! that shape would assert a signed trust-list snapshot this node does not
//! have.
//!
//! # Auth and router placement: public, by the same reasoning as the rest of
//! # the Monitor API
//!
//! Unauthenticated and on **both** listeners, including the Tor-facing
//! `public_router` — matching `/redaction/issuer-key`, which is likewise
//! unauthenticated because a public key is public by definition.
//!
//! This endpoint is deliberately treated as unlike
//! `GET /monitor/proof/blake3/absence`, which `api::monitor` excludes from
//! `public_router` because a caller-chosen record key plus a present/absent
//! answer is an existence oracle. Here there is **no caller-chosen input at
//! all**: the response is a constant set of public keys and their
//! operator-configured windows, identical for every caller, and it reveals
//! nothing about which records exist, who holds them, or what was ingested.
//! It leaks strictly less than `/monitor/checkpoints`, which is already
//! public and already serves these keys' signatures.

use axum::{extract::State, http::StatusCode, Json};
use serde::Serialize;

use olympus_crypto::trust_list::TrustRole;

use crate::api::trusted_issuers::{issuers_for_role, TrustedIssuer};
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "detail": detail })))
}

/// The wire value of [`CheckpointAuthoritiesResponse::window_bounds`]. A
/// consumer that does not recognise this string MUST NOT guess the
/// convention — see the module docs on why it is not ADR-0041's.
pub const WINDOW_BOUNDS_INCLUSIVE: &str = "inclusive";

/// One `CheckpointAuthority`-role trusted issuer: its **public** Baby Jubjub
/// coordinates and the validity window under which this node accepts its
/// snapshot signatures.
///
/// Public coordinates only — there is no field here, and no field reachable
/// from here, that carries private key material. `state.bjj_authority_key` is
/// never read by this module.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointAuthorityEntry {
    /// Baby Jubjub public key: `x`/`y` as 64-char lowercase hex of the
    /// canonical 32-byte big-endian coordinate — the encoding
    /// `zk::chunk::fr_to_hex` produces and the `/monitor/proof/{hash}`
    /// witness already uses for its root and signature fields.
    pub pubkey: CheckpointAuthorityPubKey,
    /// The ADR-0041 wire tag of the role these entries are scoped to. Always
    /// [`TrustRole::CheckpointAuthority`]'s tag; carried per entry so a
    /// consumer that stores entries individually keeps the scope attached to
    /// the key rather than to the envelope it arrived in.
    pub role: &'static str,
    /// Earliest signing time (Unix seconds, **inclusive**) this issuer is
    /// accepted for. `null` = no lower bound.
    pub valid_from: Option<i64>,
    /// Latest signing time (Unix seconds, **inclusive** — see the module
    /// docs) this issuer is accepted for. `null` = no upper bound. A value in
    /// the past marks a retired key, which is still served so snapshots
    /// signed inside its window keep verifying offline.
    pub valid_until: Option<i64>,
}

/// This node's `CheckpointAuthority` trust anchors, ready to pin.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointAuthoritiesResponse {
    /// ADR-0041 wire tag of the role every entry is scoped to.
    pub role: &'static str,
    /// Which bound convention [`CheckpointAuthorityEntry::valid_from`] /
    /// `valid_until` follow. Always [`WINDOW_BOUNDS_INCLUSIVE`]: this is
    /// stated on the wire rather than left to a reader's ADR-0041 assumption,
    /// because ADR-0041's own windows are half-open and the mismatch would be
    /// an off-by-one at exactly the boundary the window adjudicates.
    pub window_bounds: &'static str,
    /// Always `true`: these keys are reported by the node being audited. A
    /// consumer MUST surface this and keep the anchor overridable with an
    /// out-of-band key — see the module docs' trust note.
    pub self_reported: bool,
    /// The `CheckpointAuthority`-role entries, in the node's own trusted-set
    /// order (bootstrap primary first, then env entries, then authority
    /// registry rows). Never empty — an empty set is a `503`, not a `200`.
    pub entries: Vec<CheckpointAuthorityEntry>,
}

/// A Baby Jubjub public key as served here: each coordinate as 64-char
/// lowercase hex of its canonical 32-byte big-endian encoding.
#[derive(Debug, Serialize)]
pub struct CheckpointAuthorityPubKey {
    /// The `x` coordinate.
    pub x: String,
    /// The `y` coordinate.
    pub y: String,
}

/// Canonical 32-byte big-endian encoding of a BN254 field element, i.e. the
/// byte form `fr_to_hex` hex-encodes.
fn fr_to_be_bytes(f: &ark_bn254::Fr) -> [u8; 32] {
    use ark_ff::{BigInteger, PrimeField};
    let bytes = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    // BN254's `BigInt<4>` is exactly 32 bytes, so this is a plain copy;
    // right-aligning defensively rather than index-panicking keeps it honest
    // if a future field type were ever narrower.
    let len = out.len().min(bytes.len());
    let dst_start = out.len() - len;
    let src_start = bytes.len() - len;
    out[dst_start..].copy_from_slice(&bytes[src_start..]);
    out
}

fn entry_of(issuer: &TrustedIssuer) -> CheckpointAuthorityEntry {
    CheckpointAuthorityEntry {
        pubkey: CheckpointAuthorityPubKey {
            x: hex::encode(fr_to_be_bytes(&issuer.pubkey.x)),
            y: hex::encode(fr_to_be_bytes(&issuer.pubkey.y)),
        },
        role: TrustRole::CheckpointAuthority.wire_tag(),
        valid_from: issuer.valid_from,
        valid_until: issuer.valid_until,
    }
}

/// Serve the `CheckpointAuthority`-role entries of this node's trusted-issuer
/// set — the exact anchor `api::monitor::proof` computes `serverReportsValid`
/// against, so an offline verifier that applies the same role filter and
/// window check reaches the same verdict without trusting this server's
/// computation.
///
/// `503` when the node has no `CheckpointAuthority` issuer at all: it can
/// verify no snapshot in that state (`serverReportsValid` is unconditionally
/// `false`), and it emits no checkpoints and `503`s on ingest for the same
/// reason. A `200` carrying an empty array invites a consumer to read "no
/// anchor needed" instead of "this node cannot verify", so the empty set
/// fails closed — mirroring `/redaction/issuer-key`'s `503` when it has no
/// signing key.
pub async fn get_checkpoint_authorities(
    State(state): State<AppState>,
) -> Result<Json<CheckpointAuthoritiesResponse>, ApiError> {
    let entries: Vec<CheckpointAuthorityEntry> =
        issuers_for_role(&state.bjj_trusted_issuers, TrustRole::CheckpointAuthority)
            .map(entry_of)
            .collect();

    if entries.is_empty() {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "No CheckpointAuthority trust anchor is configured on this node: it can verify \
             no ledger snapshot. Obtain the authority key out-of-band.",
        ));
    }

    Ok(Json(CheckpointAuthoritiesResponse {
        role: TrustRole::CheckpointAuthority.wire_tag(),
        window_bounds: WINDOW_BOUNDS_INCLUSIVE,
        self_reported: true,
        entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk::proof::fr_to_decimal;
    use crate::zk::witness::baby_jubjub::BabyJubJubPubKey;

    /// A deterministic, subgroup-valid Baby Jubjub key — the same device
    /// `api::trusted_issuers`' own tests use, so entries here are shaped like
    /// ones that survive `parse_entry`'s subgroup gate.
    fn real_key(seed: u8) -> BabyJubJubPubKey {
        BabyJubJubPubKey::from_private(&[seed; 32]).expect("pubkey derive")
    }

    fn issuer(pubkey: BabyJubJubPubKey, roles: Vec<TrustRole>) -> TrustedIssuer {
        TrustedIssuer {
            x_dec: fr_to_decimal(&pubkey.x),
            y_dec: fr_to_decimal(&pubkey.y),
            pubkey,
            valid_from: None,
            valid_until: None,
            roles,
        }
    }

    fn state_with(issuers: Vec<TrustedIssuer>) -> AppState {
        let mut state = AppState::new(None);
        state.bjj_trusted_issuers = issuers;
        state
    }

    async fn body_of(state: AppState) -> CheckpointAuthoritiesResponse {
        let Json(body) = get_checkpoint_authorities(State(state))
            .await
            .expect("must serve the anchor set");
        body
    }

    #[tokio::test]
    async fn returns_503_when_no_checkpoint_authority_is_configured() {
        let (status, _) = get_checkpoint_authorities(State(AppState::new(None)))
            .await
            .expect_err("an empty trusted set must fail closed");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn pubkey_hex_is_the_canonical_32_byte_big_endian_coordinate() {
        let key = real_key(0x51);
        let body = body_of(state_with(vec![issuer(key, Vec::new())])).await;
        assert_eq!(body.entries.len(), 1);
        let wire = &body.entries[0].pubkey;
        // Independent of the handler's own encoder: decode the served hex
        // back to an `Fr` and require the original coordinate.
        for (hex_str, coord, name) in [(&wire.x, key.x, "x"), (&wire.y, key.y, "y")] {
            assert_eq!(hex_str.len(), 64, "{name} must be 64 hex chars");
            assert_eq!(
                *hex_str,
                hex_str.to_lowercase(),
                "{name} must be lowercase hex"
            );
            let raw = hex::decode(hex_str).expect("served hex must decode");
            let round_tripped =
                <ark_bn254::Fr as ark_ff::PrimeField>::from_be_bytes_mod_order(&raw);
            assert_eq!(
                round_tripped, coord,
                "{name} must round-trip to the coordinate"
            );
        }
    }

    /// The role filter must actually bind. Deleting the `issuers_for_role`
    /// filter from the handler makes the coordinator-only key appear here,
    /// which this assertion catches — verified by mutating the handler, not
    /// assumed from a passing run.
    #[tokio::test]
    async fn non_checkpoint_authority_entries_are_not_served() {
        let checkpoint = real_key(0x52);
        let coordinator_only = real_key(0x53);
        let revocation_only = real_key(0x54);
        let body = body_of(state_with(vec![
            // Empty roles = ALL roles, so this one is a CheckpointAuthority.
            issuer(checkpoint, Vec::new()),
            issuer(coordinator_only, vec![TrustRole::CeremonyCoordinator]),
            issuer(
                revocation_only,
                vec![TrustRole::RevocationAuthority, TrustRole::RealmAuthority],
            ),
        ]))
        .await;

        let served: Vec<&String> = body.entries.iter().map(|e| &e.pubkey.x).collect();
        let expected_x = hex::encode(fr_to_be_bytes(&checkpoint.x));
        assert_eq!(
            served,
            vec![&expected_x],
            "only the CheckpointAuthority-granting entry may be served"
        );
        for excluded in [coordinator_only, revocation_only] {
            let excluded_x = hex::encode(fr_to_be_bytes(&excluded.x));
            assert!(
                !body.entries.iter().any(|e| e.pubkey.x == excluded_x),
                "a key without the CheckpointAuthority role must be absent"
            );
        }
        assert_eq!(body.role, "checkpoint_authority");
        assert!(body
            .entries
            .iter()
            .all(|e| e.role == "checkpoint_authority"));
    }

    /// The validity window must survive onto the wire, inclusive bounds and
    /// all. An expired entry is served (so older snapshots keep verifying)
    /// but carries the past `validUntil` that marks it — dropping either
    /// field, or flattening it to `null`, fails here.
    #[tokio::test]
    async fn expired_entry_is_served_marked_by_its_window_not_silently_unbounded() {
        let retired = real_key(0x55);
        let active = real_key(0x56);
        let mut retired_issuer = issuer(retired, Vec::new());
        retired_issuer.valid_from = Some(1_600_000_000);
        retired_issuer.valid_until = Some(1_600_086_400);
        let mut active_issuer = issuer(active, Vec::new());
        active_issuer.valid_from = Some(1_600_086_401);

        // Sanity: the fixture really is expired under the server's own
        // predicate, so this test's premise is the handler's premise.
        assert!(!retired_issuer.covers(1_700_000_000));
        assert!(
            retired_issuer.covers(1_600_086_400),
            "inclusive upper bound"
        );
        assert!(active_issuer.covers(1_700_000_000));

        let body = body_of(state_with(vec![retired_issuer, active_issuer])).await;
        assert_eq!(body.entries.len(), 2, "a retired key must still be served");
        assert_eq!(body.window_bounds, WINDOW_BOUNDS_INCLUSIVE);

        let retired_x = hex::encode(fr_to_be_bytes(&retired.x));
        let served_retired = body
            .entries
            .iter()
            .find(|e| e.pubkey.x == retired_x)
            .expect("retired entry present");
        assert_eq!(served_retired.valid_from, Some(1_600_000_000));
        assert_eq!(
            served_retired.valid_until,
            Some(1_600_086_400),
            "the expiry must reach the wire — a null here would let an \
             offline verifier accept the retired key forever"
        );

        let active_x = hex::encode(fr_to_be_bytes(&active.x));
        let served_active = body
            .entries
            .iter()
            .find(|e| e.pubkey.x == active_x)
            .expect("active entry present");
        assert_eq!(served_active.valid_from, Some(1_600_086_401));
        assert_eq!(
            served_active.valid_until, None,
            "an unbounded upper bound must serialise as null, not a sentinel"
        );
    }

    /// Decision 4: the response shape carries no secret. The node holds the
    /// matching **private** authority key in `AppState`; none of it, in any
    /// encoding, may appear in the serialized body, and the body's field set
    /// must be exactly the public one.
    #[tokio::test]
    async fn response_carries_no_private_key_material() {
        let secret = [0x57u8; 32];
        let pubkey = BabyJubJubPubKey::from_private(&secret).expect("pubkey derive");
        let mut state = state_with(vec![issuer(pubkey, Vec::new())]);
        // The private half really is loaded — otherwise this test could pass
        // against a state that never had a secret to leak.
        state.bjj_authority_key = Some(std::sync::Arc::new(zeroize::Zeroizing::new(secret)));
        state.bjj_authority_pubkey = Some(pubkey);
        assert!(crate::state::secret_bytes(&state.bjj_authority_key).is_some());

        let body = body_of(state).await;
        let json = serde_json::to_value(&body).expect("response serialises");
        let text = serde_json::to_string(&json).expect("response stringifies");

        for encoding in [
            hex::encode(secret),
            hex::encode_upper(secret),
            fr_to_decimal(&<ark_bn254::Fr as ark_ff::PrimeField>::from_be_bytes_mod_order(&secret)),
        ] {
            assert!(
                !text.contains(&encoding),
                "serialized response must not contain the private key"
            );
        }

        // Pin the field set: a future field that did carry a secret would
        // have to pass through here.
        let obj = json.as_object().expect("response is an object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["entries", "role", "selfReported", "windowBounds"]);
        let entry = json["entries"][0].as_object().expect("entry is an object");
        let mut entry_keys: Vec<&str> = entry.keys().map(String::as_str).collect();
        entry_keys.sort_unstable();
        assert_eq!(entry_keys, ["pubkey", "role", "validFrom", "validUntil"]);
        let mut pubkey_keys: Vec<&str> = json["entries"][0]["pubkey"]
            .as_object()
            .expect("pubkey is an object")
            .keys()
            .map(String::as_str)
            .collect();
        pubkey_keys.sort_unstable();
        assert_eq!(pubkey_keys, ["x", "y"]);

        assert!(
            body.self_reported,
            "the convenience caveat must be on the wire"
        );
    }
}
