//! Verify-then-store pipeline for inbound peer checkpoints.
//!
//! Verify both authority signature schemes and both attestations before
//! replay handling, durable storage, or equivocation detection.

use sqlx::PgPool;
use uuid::Uuid;

use super::checkpoint::{self, PeerCheckpoint};
use super::equivocation;
use super::peer::PeerNode;
use super::FederationConfig;
use crate::zk::witness::baby_jubjub::{self, BabyJubJubPubKey, BabyJubJubSignature};

/// Outcome of [`verify_and_store`]. Caller can use these flags for
/// metrics / response bodies; the function itself is fail-closed and
/// will Err out on any verification failure before storing.
#[derive(Debug)]
pub struct VerifyOutcome {
    pub checkpoint_id: Uuid,
    /// Always `true` on success — kept in the response shape so a
    /// future "store-as-unverified" mode (e.g. backfill) can flip it
    /// without changing the API.
    pub signature_verified: bool,
    /// True when the signed append-consistency witness verified.
    pub proof_verified: bool,
    /// `true` iff this checkpoint conflicts with a previously-stored one
    /// from the same peer at the same timestamp. Only meaningful when
    /// `signature_verified == true`.
    pub equivocation_detected: bool,
    /// Whether the auto-block actually fired. Always implies
    /// `signature_verified && equivocation_detected &&
    /// config.auto_block_equivocators`.
    pub auto_blocked: bool,
    /// An already-verified statement reused its stored row.
    pub replayed: bool,
}

#[derive(Debug)]
struct VerifiedSigner {
    x_dec: String,
    y_dec: String,
}

fn verify_append_transition(peer: &PeerNode, cp: &PeerCheckpoint) -> Result<(), String> {
    let transition = cp
        .append_transition
        .as_ref()
        .ok_or_else(|| "checkpoint is missing its append-consistency witness".to_owned())?;
    let authority = BabyJubJubPubKey {
        x: crate::zk::proof::parse_fr(&peer.bjj_pubkey_x)
            .map_err(|e| format!("parse peer pubkey x for append transition: {e}"))?,
        y: crate::zk::proof::parse_fr(&peer.bjj_pubkey_y)
            .map_err(|e| format!("parse peer pubkey y for append transition: {e}"))?,
    };
    crate::anchoring::own_checkpoint::verify_append_transition(
        &transition.previous_root_hex,
        &transition.appended_leaf_hex,
        &transition.path,
        &cp.ledger_root,
        cp.tree_size,
        &authority,
        (
            &transition.signature.r8x,
            &transition.signature.r8y,
            &transition.signature.s,
        ),
    )
    .map(|_| ())
    .map_err(|e| format!("append-consistency witness rejected: {e}"))
}

fn verify_pq_attestations(peer: &PeerNode, cp: &PeerCheckpoint) -> Result<(), String> {
    let pq = cp
        .pq_signature
        .as_ref()
        .ok_or("checkpoint is missing its SLH-DSA signature")?;
    let smt = cp
        .smt_root_attestation
        .as_ref()
        .ok_or("checkpoint is missing its SMT root attestation")?;
    let transition = cp
        .append_transition
        .as_ref()
        .ok_or("checkpoint is missing its append witness")?;
    let authority = BabyJubJubPubKey {
        x: crate::zk::proof::parse_fr(&peer.bjj_pubkey_x).map_err(|e| e.to_string())?,
        y: crate::zk::proof::parse_fr(&peer.bjj_pubkey_y).map_err(|e| e.to_string())?,
    };
    let root = crate::zk::proof::parse_fr(&cp.ledger_root).map_err(|e| e.to_string())?;
    let ledger_root_hex = crate::zk::chunk::fr_to_hex(root);
    crate::anchoring::own_checkpoint::verify_smt_root_attestation(
        &cp.shard_id,
        &ledger_root_hex,
        cp.tree_size,
        &smt.root_hex,
        &authority,
        (&smt.signature.r8x, &smt.signature.r8y, &smt.signature.s),
    )?;
    let digests = crate::anchoring::checkpoint_pq::digests(
        &cp.shard_id,
        &cp.ledger_root,
        cp.tree_size,
        cp.checkpoint_timestamp,
        &cp.authority_pubkey_hash,
        &transition.previous_root_hex,
        &smt.root_hex,
    )?;
    crate::anchoring::checkpoint_pq::verify(&cp.authority_pubkey_hash, &digests, pq)
}

/// Verify a checkpoint received from `peer` and, only if verification
/// succeeds, persist it + run equivocation detection.
///
/// Used by both the push handler (`api::receive_checkpoint`) and the
/// pull loop (`gossip::process_received_checkpoint`).
pub async fn verify_and_store(
    pool: &PgPool,
    config: &FederationConfig,
    peer: &PeerNode,
    cp: &PeerCheckpoint,
) -> Result<VerifyOutcome, String> {
    // 0. Wire-version gate (audit L-F1). A mismatched version means
    //    either the peer is on an older protocol (whose field semantics
    //    we no longer match exactly) or a forward-compat envelope we
    //    can't safely parse — either way, fail fast with a clear error
    //    rather than silently treating the bytes as the current shape.
    let expected = super::PEER_CHECKPOINT_WIRE_VERSION;
    if cp.wire_version != expected {
        return Err(format!(
            "checkpoint wire_version {} not supported (expected {expected})",
            cp.wire_version
        ));
    }

    // 1. BJJ signature — fail closed on any missing or invalid field. The
    // returned coordinates are canonical and become the durable identity for
    // replay/equivocation checks; peer UUID aliases are never identities.
    let signer = verify_checkpoint_signature(peer, cp)?;
    verify_append_transition(peer, cp)?;

    verify_pq_attestations(peer, cp)?;

    // All mandatory evidence was checked before looking up the durable replay.
    // Key on the authenticated statement so hedged signatures can differ.
    let mut replay_conn = pool
        .acquire()
        .await
        .map_err(|e| format!("replay connection: {e}"))?;
    let initial_replay = find_verified_statement_replay(&mut replay_conn, &signer, cp).await?;
    drop(replay_conn);
    if let Some((checkpoint_id, equivocation_detected)) = initial_replay {
        return Ok(VerifyOutcome {
            checkpoint_id,
            signature_verified: true,
            proof_verified: true,
            equivocation_detected,
            auto_blocked: false,
            replayed: true,
        });
    }

    // Single-flight the expensive pairing check by the complete signed
    // statement. Concurrent losers wait here, then observe the durable row
    // produced by the lock holder in the replay recheck below.
    let mut tx = pool.begin().await.map_err(|e| format!("begin tx: {e}"))?;
    let statement_lock = format!(
        "checkpoint-statement:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        signer.x_dec,
        signer.y_dec,
        cp.wire_version,
        cp.checkpoint_scope,
        cp.shard_id,
        cp.ledger_root,
        cp.tree_size,
        cp.checkpoint_timestamp,
        cp.authority_pubkey_hash
    );
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(statement_lock)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("statement advisory lock: {e}"))?;
    if let Some((checkpoint_id, equivocation_detected)) =
        find_verified_statement_replay(&mut tx, &signer, cp).await?
    {
        return Ok(VerifyOutcome {
            checkpoint_id,
            signature_verified: true,
            proof_verified: true,
            equivocation_detected,
            auto_blocked: false,
            replayed: true,
        });
    }

    let proof_verified = true;

    // Steps 3-5 are ATOMIC and per-peer serialized (audit A1-03(a)). The
    // previous code ran equivocation detection in its own committed
    // transaction and THEN stored the row in a separate one. Two concurrent
    // pushes from the same peer with the same timestamp but different roots
    // each detected-before-the-other-stored, so neither saw a conflict and
    // both landed `equivocation_detected = false`. Running detect + store in
    // one transaction, gated by a per-peer transaction-scoped advisory lock,
    // forces those pushes to serialise: the second waits for the first to
    // commit, then sees the now-stored conflicting row.
    // Per-signing-identity + shard transaction-scoped advisory lock — released
    // automatically on commit/rollback. Two UUID aliases for the same BJJ key
    // therefore cannot race past equivocation detection (H-12).
    let lock_identity = format!(
        "{}:{}:{}:{}",
        signer.x_dec, signer.y_dec, cp.checkpoint_scope, cp.shard_id
    );
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(lock_identity)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("advisory lock: {e}"))?;

    // 3a. Append-chain linkage (fresh-height splice defence). The append witness
    //     proves `current_root = previous_root + one leaf`, but `previous_root`
    //     is chosen by the (potentially Byzantine) signer and was previously
    //     compared only against itself, never against a root we had accepted. A
    //     signer holding its own authority key could therefore fork its OWN
    //     history: after we accept `(R_n, size n)` it gossips `(previous = R_n',
    //     current = R_{n+1}', size n+1)` with a fresh timestamp, and — sharing
    //     neither our tree_size nor our timestamp — slips past equivocation
    //     detection un-flagged. That is the gap ADR-0031 §3's anti-rollback
    //     guarantee assumed was closed. Under the per-identity advisory lock held
    //     above (so this read is consistent), a CONTIGUOUS checkpoint
    //     (`tree_size == latest + 1`) must append onto the exact root we last
    //     accepted at that height; a mismatch is a history splice and is flagged
    //     as equivocation. Non-contiguous jumps (`> latest + 1`, e.g. legitimate
    //     catch-up after downtime) carry no intermediate root we could check, so
    //     they are accepted un-chained rather than rejected — the residual is
    //     documented in docs/federation.md.
    let latest_verified: Option<(i64, String)> = sqlx::query_as(
        "SELECT tree_size, ledger_root
           FROM peer_checkpoints
          WHERE signer_pubkey_x = $1 AND signer_pubkey_y = $2
            AND checkpoint_scope = $3 AND shard_id = $4
            AND wire_version IN (2, 3, 4) AND verified = TRUE
          ORDER BY tree_size DESC
          LIMIT 1",
    )
    .bind(&signer.x_dec)
    .bind(&signer.y_dec)
    .bind(&cp.checkpoint_scope)
    .bind(&cp.shard_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| format!("latest-checkpoint lookup: {e}"))?;
    let chain_broken = match (&latest_verified, cp.append_transition.as_ref()) {
        (Some((latest_size, latest_root_dec)), Some(transition))
            if cp.tree_size == latest_size + 1 =>
        {
            // Compare the witness's previous_root (hex) to the root we accepted
            // at the previous height, via the canonical Fr hex encoding.
            let expected_prev_hex = crate::zk::proof::parse_fr(latest_root_dec)
                .map(crate::zk::chunk::fr_to_hex)
                .map_err(|e| format!("stored ledger_root is not canonical Fr: {e}"))?;
            expected_prev_hex != transition.previous_root_hex
        }
        _ => false,
    };

    // 3. Equivocation detection (only on verified checkpoints). Runs BEFORE
    //    the store INSERT so it sees prior rows, not itself; broadened to
    //    flag conflicts at the same timestamp OR the same tree_size (audit
    //    A1-03(b)). A broken append chain (3a) is folded in as equivocation.
    // `&mut *tx` reborrows the transaction as the `&mut PgConnection` these
    // helpers take, leaving `tx` usable for the later `commit()`.
    let equivocated = equivocation::check_and_flag(&mut tx, &signer.x_dec, &signer.y_dec, cp)
        .await
        .map_err(|e| format!("equivocation check: {e}"))?
        || chain_broken;

    // 4. Auto-block — only when BOTH the sig was valid AND equivocation
    //    was detected AND the operator opted in. In-tx so it's atomic with
    //    detection + store.
    let auto_blocked = if equivocated && config.auto_block_equivocators {
        equivocation::auto_block_identity(&mut tx, &signer.x_dec, &signer.y_dec)
            .await
            .map_err(|e| format!("auto-block: {e}"))?;
        true
    } else {
        false
    };

    // 5. Store — flag the row as `verified = proof_verified` so the UI can
    //    distinguish "sig OK, proof OK" from "sig OK, proof absent", and
    //    stamp `equivocation_detected = equivocated` so a row landing into an
    //    already-detected conflict is itself flagged.
    let checkpoint_id = checkpoint::store_peer_checkpoint(
        &mut tx,
        peer.id,
        &signer.x_dec,
        &signer.y_dec,
        cp,
        proof_verified,
        equivocated,
    )
    .await
    .map_err(|e| format!("store: {e}"))?;

    tx.commit().await.map_err(|e| format!("commit tx: {e}"))?;

    Ok(VerifyOutcome {
        checkpoint_id,
        signature_verified: true,
        proof_verified,
        equivocation_detected: equivocated,
        auto_blocked,
        replayed: false,
    })
}

/// Find a previously verified durable row for the authenticated signed
/// statement. The unique v2 statement index guarantees at most one match.
async fn find_verified_statement_replay(
    conn: &mut sqlx::PgConnection,
    signer: &VerifiedSigner,
    cp: &PeerCheckpoint,
) -> Result<Option<(Uuid, bool)>, String> {
    sqlx::query_as(
        "SELECT id, equivocation_detected
           FROM peer_checkpoints
          WHERE signer_pubkey_x = $1
            AND signer_pubkey_y = $2
            AND wire_version = $3
            AND checkpoint_scope = $4
            AND shard_id = $5
            AND ledger_root = $6
            AND tree_size = $7
            AND checkpoint_timestamp = $8
            AND authority_pubkey_hash = $9
            AND verified = true
          LIMIT 1",
    )
    .bind(&signer.x_dec)
    .bind(&signer.y_dec)
    .bind(i16::from(cp.wire_version))
    .bind(&cp.checkpoint_scope)
    .bind(&cp.shard_id)
    .bind(&cp.ledger_root)
    .bind(cp.tree_size)
    .bind(cp.checkpoint_timestamp)
    .bind(&cp.authority_pubkey_hash)
    .fetch_optional(conn)
    .await
    .map_err(|e| format!("checkpoint replay lookup: {e}"))
}

/// Verify the BJJ-EdDSA signature on a peer checkpoint.
///
/// Returns `Ok(())` on success; otherwise an explanatory `Err(String)`.
/// Fails closed on:
///   - missing `bjj_signature` block,
///   - any signature/pubkey field that isn't a parseable Fr,
///   - signature verification rejection by `baby_jubjub::verify_signature`
///     (which itself enforces R8 + pubkey subgroup membership before
///     delegating to iden3 — audit M-1).
fn verify_checkpoint_signature(
    peer: &PeerNode,
    cp: &PeerCheckpoint,
) -> Result<VerifiedSigner, String> {
    let sig_wire = cp
        .bjj_signature
        .as_ref()
        .ok_or_else(|| "checkpoint missing bjj_signature".to_owned())?;

    // Parse the peer's pinned pubkey (from peer_nodes row).
    let px = crate::zk::proof::parse_fr(&peer.bjj_pubkey_x)
        .map_err(|e| format!("peer pubkey x parse: {e}"))?;
    let py = crate::zk::proof::parse_fr(&peer.bjj_pubkey_y)
        .map_err(|e| format!("peer pubkey y parse: {e}"))?;
    let pubkey = BabyJubJubPubKey { x: px, y: py };
    let x_dec = crate::zk::proof::fr_to_decimal(&px);
    let y_dec = crate::zk::proof::fr_to_decimal(&py);

    if cp.checkpoint_scope != crate::anchoring::CHECKPOINT_SCOPE_SHARD {
        return Err(format!(
            "checkpoint_scope {:?} is unsupported; v2 requires {:?}",
            cp.checkpoint_scope,
            crate::anchoring::CHECKPOINT_SCOPE_SHARD
        ));
    }
    if !crate::api::ingest::sanitize_shard(&cp.shard_id) {
        return Err("checkpoint shard_id is invalid".to_owned());
    }
    if cp.tree_size < 0 || cp.checkpoint_timestamp < 0 {
        return Err(
            "checkpoint tree_size and checkpoint_timestamp must be non-negative".to_owned(),
        );
    }

    // Parse signature components.
    let r8x =
        crate::zk::proof::parse_fr(&sig_wire.r8x).map_err(|e| format!("sig r8x parse: {e}"))?;
    let r8y =
        crate::zk::proof::parse_fr(&sig_wire.r8y).map_err(|e| format!("sig r8y parse: {e}"))?;
    let s = crate::zk::proof::parse_fr(&sig_wire.s).map_err(|e| format!("sig s parse: {e}"))?;
    if crate::zk::proof::fr_to_decimal(&r8x) != sig_wire.r8x
        || crate::zk::proof::fr_to_decimal(&r8y) != sig_wire.r8y
        || crate::zk::proof::fr_to_decimal(&s) != sig_wire.s
    {
        return Err("BJJ signature components must use canonical decimal encoding".to_owned());
    }
    let signature = BabyJubJubSignature { r8x, r8y, s };

    // Canonical decimal field encoding is mandatory on the wire. This closes
    // the producer-hex/receiver-decimal split without accepting two spellings
    // of one root (H-05).
    let ledger_root = crate::zk::proof::parse_fr(&cp.ledger_root)
        .map_err(|e| format!("ledger_root parse: {e}"))?;
    let root_dec = crate::zk::proof::fr_to_decimal(&ledger_root);
    if root_dec != cp.ledger_root {
        return Err("ledger_root must be canonical decimal BN254 Fr".to_owned());
    }
    let authority_hash = crate::zk::proof::parse_fr(&cp.authority_pubkey_hash)
        .map_err(|e| format!("authority_pubkey_hash parse: {e}"))?;
    let authority_dec = crate::zk::proof::fr_to_decimal(&authority_hash);
    if authority_dec != cp.authority_pubkey_hash {
        return Err("authority_pubkey_hash must be canonical decimal BN254 Fr".to_owned());
    }
    let expected_authority_hash = pubkey
        .authority_hash()
        .map_err(|e| format!("peer authority hash: {e}"))?;
    if expected_authority_hash != authority_hash {
        return Err(
            "checkpoint authority_pubkey_hash does not match pinned peer BJJ identity".to_owned(),
        );
    }
    let msg = crate::anchoring::checkpoint_signing_message_v2(
        &cp.checkpoint_scope,
        &cp.shard_id,
        &ledger_root,
        cp.tree_size,
        cp.checkpoint_timestamp,
        &authority_hash,
    );

    if !baby_jubjub::verify_signature(&pubkey, &signature, msg) {
        return Err("BJJ signature verification failed".to_owned());
    }
    Ok(VerifiedSigner { x_dec, y_dec })
}

#[cfg(test)]
mod tests {
    //! Audit M-F1: federation hardening from #1050 (H-11, H-5, H-12, M-1)
    //! was previously untested at the unit level — any future refactor
    //! could silently regress those fixes. These tests cover the
    //! pure-function pieces of the verify pipeline that don't need a
    //! live Postgres; the DB-bound `verify_and_store` + equivocation
    //! detection await a workspace-wide pg_embed test harness.
    use super::*;
    use crate::federation::checkpoint::{BjjSignatureWire, PeerCheckpoint};
    use crate::federation::peer::PeerNode;
    use crate::zk::witness::baby_jubjub;
    use chrono::Utc;
    use uuid::Uuid;

    use crate::zk::proof::fr_to_decimal;

    /// Build a checkpoint signed by the given key, with `ledger_root`
    /// as the wire field. Mirrors the producer in
    /// `checkpoint::build_own_checkpoint` so the verify path sees the
    /// same canonical message shape.
    fn signed_checkpoint(priv_key: &[u8; 32], ledger_root_dec: &str, ts: i64) -> PeerCheckpoint {
        let ledger_root = crate::zk::proof::parse_fr(ledger_root_dec).unwrap();
        let pubkey = baby_jubjub::BabyJubJubPubKey::from_private(priv_key).unwrap();
        let authority_hash = pubkey.authority_hash().unwrap();
        let msg = crate::anchoring::checkpoint_signing_message_v2(
            crate::anchoring::CHECKPOINT_SCOPE_SHARD,
            "files",
            &ledger_root,
            1,
            ts,
            &authority_hash,
        );
        let sig = baby_jubjub::sign(priv_key, msg).unwrap();
        PeerCheckpoint {
            wire_version: PeerCheckpoint::current_version(),
            checkpoint_scope: crate::anchoring::CHECKPOINT_SCOPE_SHARD.to_owned(),
            shard_id: "files".to_owned(),
            ledger_root: ledger_root_dec.to_owned(),
            tree_size: 1,
            checkpoint_timestamp: ts,
            authority_pubkey_hash: fr_to_decimal(&authority_hash),
            pq_signature: None,
            smt_root_attestation: None,
            append_transition: None,
            bjj_signature: Some(BjjSignatureWire {
                r8x: fr_to_decimal(&sig.r8x),
                r8y: fr_to_decimal(&sig.r8y),
                s: fr_to_decimal(&sig.s),
            }),
        }
    }

    fn peer_for(pubkey: &baby_jubjub::BabyJubJubPubKey) -> PeerNode {
        PeerNode {
            id: Uuid::new_v4(),
            name: Some("test".to_owned()),
            onion_address: "abcd.onion".to_owned(),
            bjj_pubkey_x: fr_to_decimal(&pubkey.x),
            bjj_pubkey_y: fr_to_decimal(&pubkey.y),
            trust_status: "trusted".to_owned(),
            cosign_credential_types: serde_json::json!([]),
            last_seen_at: None,
            added_at: Utc::now().naive_utc(),
            removed_at: None,
            last_pull_error_at: None,
            last_pull_error_msg: None,
        }
    }

    #[test]
    fn v4_refuses_missing_pq_signature() {
        let key = [7u8; 32];
        let pubkey = baby_jubjub::BabyJubJubPubKey::from_private(&key).unwrap();
        let cp = signed_checkpoint(&key, "1", 1_700_000_000);
        let error = verify_pq_attestations(&peer_for(&pubkey), &cp).unwrap_err();
        assert!(error.contains("missing its SLH-DSA signature"));
    }

    #[test]
    fn verify_signature_accepts_valid_checkpoint() {
        // Audit M-F1 baseline: a checkpoint produced via the documented
        // build_own_checkpoint pipeline (Poseidon(ledger_root, ts) + BJJ
        // sign with authority key, verifier checks against the same
        // recipe) must verify. Catches accidental reshuffles of the
        // canonical message recipe on either the producer or verifier
        // side.
        let priv_key = [7u8; 32];
        let pubkey = baby_jubjub::BabyJubJubPubKey::from_private(&priv_key).unwrap();
        let cp = signed_checkpoint(&priv_key, "1234567890", 1_700_000_000);
        let peer = peer_for(&pubkey);
        assert!(verify_checkpoint_signature(&peer, &cp).is_ok());
    }

    #[test]
    fn verify_signature_rejects_tampered_ledger_root() {
        // Audit M-F1: flipping the ledger_root after signing must break
        // verification. The previous BJJ-EdDSA hardening (M-1) is
        // pointless if a downstream refactor lets a tampered root through.
        let priv_key = [11u8; 32];
        let pubkey = baby_jubjub::BabyJubJubPubKey::from_private(&priv_key).unwrap();
        let mut cp = signed_checkpoint(&priv_key, "1234567890", 1_700_000_000);
        cp.ledger_root = "9999999999".to_owned();
        let peer = peer_for(&pubkey);
        let err = verify_checkpoint_signature(&peer, &cp).expect_err("tamper must reject");
        assert!(err.contains("verification failed"), "got: {err}");
    }

    #[test]
    fn verify_signature_rejects_relabelled_shard_height_or_timestamp() {
        let priv_key = [12u8; 32];
        let pubkey = baby_jubjub::BabyJubJubPubKey::from_private(&priv_key).unwrap();
        let peer = peer_for(&pubkey);
        let original = signed_checkpoint(&priv_key, "1234567890", 1_700_000_000);

        let mut shard = original.clone();
        shard.shard_id = "other".to_owned();
        assert!(verify_checkpoint_signature(&peer, &shard).is_err());

        let mut height = original.clone();
        height.tree_size += 1;
        assert!(verify_checkpoint_signature(&peer, &height).is_err());

        let mut timestamp = original;
        timestamp.checkpoint_timestamp += 1;
        assert!(verify_checkpoint_signature(&peer, &timestamp).is_err());
    }

    #[test]
    fn verify_signature_rejects_hex_or_noncanonical_decimal_root() {
        let priv_key = [14u8; 32];
        let pubkey = baby_jubjub::BabyJubJubPubKey::from_private(&priv_key).unwrap();
        let peer = peer_for(&pubkey);
        let mut cp = signed_checkpoint(&priv_key, "15", 1_700_000_000);
        cp.ledger_root = "0f".to_owned();
        assert!(verify_checkpoint_signature(&peer, &cp).is_err());

        cp.ledger_root = "015".to_owned();
        let err = verify_checkpoint_signature(&peer, &cp)
            .expect_err("non-canonical decimal must reject before signature verification");
        assert!(err.contains("canonical"), "got: {err}");
    }

    #[test]
    fn verify_signature_rejects_noncanonical_signature_components() {
        let priv_key = [15u8; 32];
        let pubkey = baby_jubjub::BabyJubJubPubKey::from_private(&priv_key).unwrap();
        let peer = peer_for(&pubkey);
        let mut cp = signed_checkpoint(&priv_key, "15", 1_700_000_000);
        let sig = cp.bjj_signature.as_mut().unwrap();
        sig.r8x.insert(0, '0');
        let err = verify_checkpoint_signature(&peer, &cp)
            .expect_err("alternate textual encoding of a signature must reject");
        assert!(err.contains("canonical"), "got: {err}");
    }

    #[test]
    fn verify_signature_fails_closed_on_missing_signature() {
        // Audit M-F1: a missing bjj_signature field must fail closed
        // — never "no signature provided, default to trusted." The
        // verify pipeline rejects upfront so equivocation detection
        // never runs on unverified data (audit H-12 / F-3 prerequisite).
        let priv_key = [13u8; 32];
        let pubkey = baby_jubjub::BabyJubJubPubKey::from_private(&priv_key).unwrap();
        let mut cp = signed_checkpoint(&priv_key, "1234567890", 1_700_000_000);
        cp.bjj_signature = None;
        let peer = peer_for(&pubkey);
        let err = verify_checkpoint_signature(&peer, &cp).expect_err("missing sig must reject");
        assert!(err.contains("missing bjj_signature"), "got: {err}");
    }

    #[test]
    fn verify_signature_rejects_wrong_peer_pubkey() {
        // Audit M-F1: a checkpoint signed by key A must not verify
        // under peer B's pinned pubkey. Catches a regression where
        // peer.bjj_pubkey_{x,y} stopped being used in the verify path.
        let priv_a = [21u8; 32];
        let priv_b = [22u8; 32];
        let pub_b = baby_jubjub::BabyJubJubPubKey::from_private(&priv_b).unwrap();
        let cp_signed_by_a = signed_checkpoint(&priv_a, "1234567890", 1_700_000_000);
        let peer_b = peer_for(&pub_b);
        assert!(verify_checkpoint_signature(&peer_b, &cp_signed_by_a).is_err());
    }
}
