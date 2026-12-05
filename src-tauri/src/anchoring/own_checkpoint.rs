//! Canonical "this node's own checkpoint" producer.
//!
//! Red-team CR-5 + CR-7: before this module existed, the anchor cron read
//! `ingest_records.merkle_root` (BLAKE3) — a column the v0.9 ingest path
//! never writes — and federation `build_own_checkpoint` separately read
//! `ingest_records.snapshot_root` (Poseidon). Two different hash families
//! committed to the same logical state, the anchor row could never join
//! back to a persisted checkpoint, and the cron was inert.
//!
//! This module unifies the producer: one always-built function reads the
//! latest ingest snapshot, builds the existence witness, runs the
//! Groth16 prove, signs the Poseidon `snapshot_root` under the BJJ
//! authority key, computes the domain-separated anchor digest, and
//! inserts a single row in `own_checkpoints`. Both the anchor cron AND
//! the federation `build_own_checkpoint` consume the resulting row.
//!
//! No federation feature gate — the producer runs in default ship
//! builds whenever `OLYMPUS_ANCHOR_*` env vars are configured. The
//! federation feature only controls whether the row is then gossiped
//! over Tor.
//!
//! ADR-0044: the same row also BJJ-signs the shard's BLAKE3 CD-HS-ST
//! parser-bound SMT subtree root (`olympus_crypto::SmtRootAttestation`),
//! bound to this checkpoint's `(ledger_root, tree_size)` so it cannot be
//! replayed against a different snapshot. This is a second, independent
//! attestation alongside the Poseidon `TransitionAttestation` above — until
//! now nothing signed or anchored the BLAKE3 tree's root, so a
//! `PersistentSmt::prove` witness had no signed statement to verify
//! against.

use std::{collections::HashMap, path::Path};

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use futures_util::TryStreamExt;
use sqlx::PgPool;
use uuid::Uuid;

use crate::zk::witness::baby_jubjub::BabyJubJubPubKey;

/// One persisted row in `own_checkpoints`. The cron's anchor pipeline
/// reads `anchor_hash` and `id`; federation's gossip reads everything
/// (sig, public_signals, proof) to assemble the wire envelope.
#[derive(Debug, Clone)]
pub struct OwnCheckpointRow {
    pub id: Uuid,
    pub format_version: i16,
    pub checkpoint_scope: Option<String>,
    pub shard_id: Option<String>,
    pub ledger_root: String,
    pub tree_size: i64,
    pub checkpoint_timestamp: i64,
    pub authority_pubkey_hash: Option<String>,
    /// Signing public key pinned at emission time so historical bundles remain
    /// exportable after authority-key rotation.
    pub authority_pubkey_x: Option<String>,
    pub authority_pubkey_y: Option<String>,
    pub sig_r8x: Option<String>,
    pub sig_r8y: Option<String>,
    pub sig_s: Option<String>,
    pub anchor_hash: [u8; 32],
    pub groth16_proof: Option<serde_json::Value>,
    pub public_signals: Option<Vec<String>>,
    // Red-team C1 / migration 0042: Ed25519 signature over `anchor_hash`.
    // Pinned at checkpoint emission time so re-export via the bundle
    // producer is byte-identical even after key rotation. NULL when no
    // OLYMPUS_INGEST_SIGNING_KEY is loaded.
    pub ed25519_pubkey_hex: Option<String>,
    pub ed25519_signature_hex: Option<String>,
    // ADR-0031 §2 / migration 0049+0053: the append-only transition this
    // checkpoint witnesses — `transition_original_root → ledger_root over tree_size`,
    // BJJ-signed over `olympus_crypto::persist_message(...)` reduced mod l.
    // `transition_original_root` is the immediately preceding tree root; the
    // historical column name is retained for schema compatibility.
    pub transition_original_root: Option<String>,
    /// Canonical one-leaf append witness. Folding an empty leaf and the new
    /// leaf over this path reconstructs the previous/current roots.
    pub transition_path: Option<serde_json::Value>,
    pub transition_leaf: Option<String>,
    pub transition_sig_r8x: Option<String>,
    pub transition_sig_r8y: Option<String>,
    pub transition_sig_s: Option<String>,
    // ADR-0044 / migration 0060: BJJ-signed attestation of the shard's BLAKE3
    // CD-HS-ST SMT subtree root at this checkpoint's (ledger_root, tree_size).
    pub blake3_smt_root: Option<String>,
    pub blake3_smt_sig_r8x: Option<String>,
    pub blake3_smt_sig_r8y: Option<String>,
    pub blake3_smt_sig_s: Option<String>,
    // ADR-0033 / migration 0061: the M-of-N checkpoint-quorum parameters this
    // row was co-signed under, pinned once at first collection so a later
    // change to `OLYMPUS_CHECKPOINT_QUORUM_THRESHOLD` or the trusted-peer set
    // cannot silently re-scope an in-flight or already-collected quorum.
    /// `M`. `NULL` until the gossip loop first attempts quorum collection for
    /// this checkpoint.
    pub checkpoint_quorum_threshold: Option<i32>,
    /// The pinned `N` signer set (JSON array of `{"x": <dec>, "y": <dec>}`),
    /// same shape as `key_credentials.quorum_signers`.
    pub checkpoint_quorum_signers: Option<serde_json::Value>,
}

/// Resolve the Ed25519 signing key from the same env var precedence
/// `anchoring::rekor` uses (dedicated `OLYMPUS_ANCHOR_SIGN_KEY` →
/// fallback `OLYMPUS_INGEST_SIGNING_KEY`). Returns `None` only when
/// neither is set — we don't refuse to write the checkpoint row in
/// that case; the bundle producer just won't emit a bundle for it.
fn resolve_ed25519_signing_key() -> Option<ed25519_dalek::SigningKey> {
    use ed25519_dalek::SigningKey;
    let hex_str = std::env::var("OLYMPUS_ANCHOR_SIGN_KEY")
        .or_else(|_| std::env::var("OLYMPUS_INGEST_SIGNING_KEY"))
        .ok()?;
    let bytes = hex::decode(hex_str.trim()).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(SigningKey::from_bytes(&arr))
}

/// Ed25519-sign `anchor_hash` with the resolved signing key. Returns
/// `(pubkey_hex, signature_hex)`. The bundle producer reads both back
/// from the row verbatim; verification is RFC 8032 (`@noble/ed25519`
/// in the JS verifier).
fn sign_anchor_hash_ed25519(anchor_hash: &[u8; 32]) -> Option<(String, String)> {
    use ed25519_dalek::Signer;
    let sk = resolve_ed25519_signing_key()?;
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    let sig_hex = hex::encode(sk.sign(anchor_hash).to_bytes());
    Some((pubkey_hex, sig_hex))
}

/// Build a fresh own-checkpoint row from the latest ingest snapshot and
/// persist it. Returns:
///   - `Ok(None)` when no complete Poseidon snapshot exists or the parser
///     SMT covers a different record set.
///   - `Ok(Some(row))` — successfully built and inserted. Row id is the
///     `checkpoint_id` to pass downstream to `anchor_all`.
///   - `Err(_)` — DB or prove failure. Caller (cron) logs and skips
///     the tick; federation surfaces to the gossip loop.
///
/// `proofs_dir = None` is honoured for the "no Groth16, no signature"
/// degenerate case: a checkpoint row is still written so the anchor
/// receipts can join to *something*, but the row's `groth16_proof`,
/// `public_signals`, and sig fields are NULL. Federation refuses to
/// gossip such a row (H-11/M-5 null-proof rejection still applies).
pub async fn build_and_persist(
    pool: &PgPool,
    bjj_key: Option<&[u8; 32]>,
    bjj_pubkey: Option<&BabyJubJubPubKey>,
    proofs_dir: Option<&Path>,
) -> Result<Option<OwnCheckpointRow>, String> {
    // 1. Pull the latest ingest snapshot. Match the federation query
    //    shape exactly so cron + federation read the same predicate.
    let snap: Option<Snapshot> = sqlx::query_as(
        "SELECT shard_id, content_hash, original_root, snapshot_root,
                snapshot_index, snapshot_size, snapshot_path, snapshot_sig
         FROM ingest_records
         WHERE original_root IS NOT NULL
           AND snapshot_root  IS NOT NULL
           AND snapshot_index IS NOT NULL
           AND snapshot_size  IS NOT NULL
           AND snapshot_path  IS NOT NULL
           AND snapshot_sig   IS NOT NULL
           AND snapshot_committed = TRUE
         ORDER BY ts DESC
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query latest snapshot: {e}"))?;

    let Some(snap) = snap else {
        return Ok(None);
    };
    if !crate::api::ingest::sanitize_shard(&snap.shard_id) {
        return Err(format!(
            "latest snapshot has invalid shard_id {:?}; refusing to sign or anchor it",
            snap.shard_id
        ));
    }

    let bjj_pubkey = bjj_pubkey.ok_or_else(|| {
        "a BJJ authority public key is required to validate snapshot provenance before checkpointing"
            .to_owned()
    })?;
    crate::zk::witness::baby_jubjub::validate_pubkey_subgroup(bjj_pubkey)
        .map_err(|e| format!("checkpoint authority public key is invalid: {e}"))?;
    if let Some(key) = bjj_key {
        let derived = BabyJubJubPubKey::from_private(key)
            .map_err(|e| format!("derive checkpoint authority public key: {e}"))?;
        if derived.x != bjj_pubkey.x || derived.y != bjj_pubkey.y {
            return Err(
                "checkpoint authority private key does not match the configured public key"
                    .to_owned(),
            );
        }
    }
    // Open one REPEATABLE READ transaction so the canonical Poseidon leaf
    // read and the BLAKE3 SMT subtree-root read observe the same database
    // snapshot. Without this, a concurrent ingest committing between the two
    // reads could sign a BLAKE3 root reflecting a later state than the
    // (ledger_root, tree_size) this checkpoint asserts — the two attestations
    // must describe one committed instant (review finding on PR #1631).
    let mut consistency_tx = pool
        .begin()
        .await
        .map_err(|e| format!("open snapshot-consistency transaction: {e}"))?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *consistency_tx)
        .await
        .map_err(|e| format!("set REPEATABLE READ isolation: {e}"))?;
    let Some(canonical) =
        validate_canonical_snapshot(&mut consistency_tx, &snap, bjj_pubkey).await?
    else {
        // Warn, not debug: this shard emits no checkpoint until the two trees
        // agree, and a parser-SMT write that failed outright does not resolve
        // on its own, so a stall has to be visible at the default log level.
        tracing::warn!(
            shard_id = %snap.shard_id,
            tree_size = snap.snapshot_size,
            "checkpoint deferred: parser SMT and Poseidon snapshot cover different records"
        );
        return Ok(None);
    };
    let blake3_subtree_root = shard_subtree_root_in_tx(&mut consistency_tx, &snap.shard_id).await?;
    consistency_tx
        .commit()
        .await
        .map_err(|e| format!("commit snapshot-consistency transaction: {e}"))?;

    // Snapshot roots are persisted as 32-byte hexadecimal field values. V2
    // stores and emits their one canonical decimal representation so the
    // producer and every federation/offline verifier parse identical bytes.
    let root_fr = hex_to_fr(&snap.snapshot_root)?;
    let ledger_root_dec = fr_to_decimal(&root_fr);

    // 1b. Dedup. The cron ticks on a fixed interval; if no new ingest has
    //     landed since the last tick, the snapshot `(ledger_root, tree_size)`
    //     is unchanged. Re-running the ~5-15s Groth16 prove and inserting
    //     another row for the identical state wastes CPU and accumulates
    //     duplicate checkpoints. Reuse the existing row instead. The cron is
    //     the sole, serialized producer (one task, ticks awaited in sequence),
    //     so this check-then-insert needs no extra locking.
    if let Some(existing) =
        fetch_existing_for_snapshot(pool, &snap.shard_id, &ledger_root_dec, snap.snapshot_size)
            .await?
    {
        ensure_smt_root_reusable(&existing, &blake3_subtree_root, bjj_key.is_some())?;
        return Ok(Some(existing));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    // 3. Try to build the Groth16 proof if BJJ key + proofs_dir are both
    //    available. The proof is optional at the row level — a row
    //    without a proof can still be anchored (cron just wants the
    //    digest), but federation will refuse to gossip it.
    //
    //    The proof-build path is only available with the `prover` feature
    //    (which is on by default for the desktop binary). Builds that
    //    compile this crate without `prover` (e.g. when downstream tooling
    //    consumes `olympus-desktop` as a library) still produce a
    //    correctly-signed, anchorable row via the sign-only fallback
    //    below — they just cannot gossip it.
    let (groth16_proof, public_signals_dec, sig_fields, authority_hash_dec) =
        match (bjj_key, proofs_dir) {
            #[cfg(feature = "prover")]
            (Some(key), Some(dir)) => {
                let proved =
                    try_build_proof_and_sign(&snap, root_fr, key, bjj_pubkey, dir, now).await?;
                let (proof_json, signals, sig, auth_hash) = proved;
                (Some(proof_json), Some(signals), Some(sig), Some(auth_hash))
            }
            _ => {
                // Sign-only fallback when proofs_dir is missing (e.g.
                // operator hasn't run setup_circuits.sh yet) but a BJJ
                // key IS loaded. Still writes the row so anchor receipts
                // have something to join to; the row is non-gossipable.
                let sig_and_hash = match bjj_key {
                    Some(key) => Some(sign_only(
                        root_fr,
                        key,
                        bjj_pubkey,
                        &snap.shard_id,
                        snap.snapshot_size,
                        now,
                    )?),
                    None => None,
                };
                let (sig, auth) = match sig_and_hash {
                    Some((s, a)) => (Some(s), Some(a)),
                    None => (None, None),
                };
                (None, None, sig, auth)
            }
        };

    // 4. Compute the domain-separated anchor digest from the same
    //    fields the cron previously hashed. Empty strings stand in for
    //    missing fields — that's the same convention `checkpoint_anchor_hash`
    //    uses; tests in `anchoring/mod.rs::tests::checkpoint_anchor_hash_*`
    //    cover both presence and absence of sig fields.
    let anchor_hash = super::checkpoint_anchor_hash_v2(
        super::CHECKPOINT_SCOPE_SHARD,
        &snap.shard_id,
        &ledger_root_dec,
        snap.snapshot_size,
        now,
        authority_hash_dec.as_deref().unwrap_or(""),
        sig_fields.as_ref().map(|s| s.0.as_str()),
        sig_fields.as_ref().map(|s| s.1.as_str()),
        sig_fields.as_ref().map(|s| s.2.as_str()),
    );

    // 4b. Ed25519-sign the anchor_hash with the resolved ingest signing
    //     key. Pinned here at emission time so the bundle producer can
    //     re-export bit-identical bundles after key rotation — the
    //     chain of custody requires the signature to be created once
    //     and never recomputed (court-evidence.md §6).
    let (ed25519_pubkey_hex, ed25519_signature_hex) = match sign_anchor_hash_ed25519(&anchor_hash) {
        Some((pk, sig)) => (Some(pk), Some(sig)),
        None => (None, None),
    };

    // 4c. ADR-0031 §2: bind a signed TransitionAttestation to this checkpoint.
    //     The canonical last-leaf path reconstructs the immediately preceding
    //     tree root when the leaf is replaced with zero, and the current root
    //     when the real leaf is folded over the same path. Sign both roots and
    //     the current size under the BJJ authority key. The signing-bytes domain
    //     (`OLY:SNAPSHOT:PERSIST:V1`) lives in `olympus-crypto`, so every offline
    //     verifier recomputes the same digest.
    let (
        transition_original_root,
        transition_leaf,
        transition_path,
        transition_sig_r8x,
        transition_sig_r8y,
        transition_sig_s,
    ) = match bjj_key {
        Some(key) => {
            let previous_root_hex = crate::zk::chunk::fr_to_hex(canonical.previous_root);
            let attestation = olympus_crypto::TransitionAttestation {
                // The historical field name is retained for schema
                // compatibility; its value is the immediately preceding
                // tree root, not the appended document leaf.
                original_root: hex_to_bytes32(&previous_root_hex)?,
                snapshot_root: hex_to_bytes32(&snap.snapshot_root)?,
                snapshot_size: snap.snapshot_size,
            };
            let (r8x, r8y, s) = sign_transition(key, &attestation)?;
            (
                Some(previous_root_hex),
                Some(snap.original_root.clone()),
                Some(canonical.path_json.clone()),
                Some(r8x),
                Some(r8y),
                Some(s),
            )
        }
        None => (None, None, None, None, None, None),
    };

    // 4d. ADR-0044: bind a signed SmtRootAttestation for the shard's BLAKE3
    //     CD-HS-ST SMT subtree root to this same checkpoint. Sign the root
    //     already captured above (in the same REPEATABLE READ transaction as
    //     the canonical Poseidon leaf read) jointly with the already-committed
    //     Poseidon `(ledger_root, tree_size)`, so the two attestations
    //     describe the same instant and neither can be replayed against a
    //     different snapshot. The signing-bytes domain (`OLY:SMT:ROOT:V1`)
    //     lives in `olympus-crypto`, so every offline verifier recomputes the
    //     same digest.
    let (blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s) = match bjj_key
    {
        Some(key) => {
            let attestation = olympus_crypto::SmtRootAttestation {
                shard_id: snap.shard_id.as_bytes().to_vec(),
                ledger_root: hex_to_bytes32(&snap.snapshot_root)?,
                tree_size: snap.snapshot_size,
                blake3_smt_root: blake3_subtree_root,
            };
            let (r8x, r8y, s) = sign_smt_root(key, &attestation)?;
            (
                Some(hex::encode(blake3_subtree_root)),
                Some(r8x),
                Some(r8y),
                Some(s),
            )
        }
        None => (None, None, None, None),
    };

    // 5. Insert. UUID generated in Rust so the return value carries it
    //    without a second round-trip.
    //
    //    Red-team CKPT-1 closure, scoped correctly by migration 0051:
    //    `ON CONFLICT (format_version, checkpoint_scope, shard_id,
    //    ledger_root, tree_size) DO NOTHING` makes the
    //    INSERT idempotent against migration 0053's partial unique index. The
    //    cron is the only legitimate writer and is serialized, so
    //    under honest operation the dedup pre-check at step 1b
    //    already prevents conflict — this clause is the fail-closed
    //    posture if (a) a concurrent operator process somehow runs
    //    a second cron, or (b) the constraint fires for any reason
    //    (e.g. an attacker-planted row). On conflict we re-fetch the
    //    surviving row and return that instead of erroring or
    //    overwriting.
    let id = Uuid::new_v4();
    let signals_json: Option<serde_json::Value> =
        public_signals_dec.as_ref().map(|v| serde_json::json!(v));
    let result = sqlx::query(
        "INSERT INTO own_checkpoints
            (id, format_version, checkpoint_scope, shard_id,
             ledger_root, tree_size, checkpoint_timestamp,
             authority_pubkey_hash, authority_pubkey_x, authority_pubkey_y,
             sig_r8x, sig_r8y, sig_s,
             anchor_hash, groth16_proof, public_signals,
             ed25519_pubkey_hex, ed25519_signature_hex,
             transition_original_root, transition_leaf, transition_path, transition_sig_r8x,
             transition_sig_r8y, transition_sig_s,
             blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s,
             dedup_enforced)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                 $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, TRUE)
         ON CONFLICT (format_version, checkpoint_scope, shard_id, ledger_root, tree_size)
         WHERE dedup_enforced IS TRUE
         DO NOTHING",
    )
    .bind(id)
    .bind(i16::from(super::CHECKPOINT_FORMAT_VERSION))
    .bind(super::CHECKPOINT_SCOPE_SHARD)
    .bind(&snap.shard_id)
    .bind(&ledger_root_dec)
    .bind(snap.snapshot_size)
    .bind(now)
    .bind(authority_hash_dec.as_deref())
    .bind(fr_to_decimal(&bjj_pubkey.x))
    .bind(fr_to_decimal(&bjj_pubkey.y))
    .bind(sig_fields.as_ref().map(|s| s.0.as_str()))
    .bind(sig_fields.as_ref().map(|s| s.1.as_str()))
    .bind(sig_fields.as_ref().map(|s| s.2.as_str()))
    .bind(&anchor_hash[..])
    .bind(&groth16_proof)
    .bind(&signals_json)
    .bind(ed25519_pubkey_hex.as_deref())
    .bind(ed25519_signature_hex.as_deref())
    .bind(transition_original_root.as_deref())
    .bind(transition_leaf.as_deref())
    .bind(&transition_path)
    .bind(transition_sig_r8x.as_deref())
    .bind(transition_sig_r8y.as_deref())
    .bind(transition_sig_s.as_deref())
    .bind(blake3_smt_root.as_deref())
    .bind(blake3_smt_sig_r8x.as_deref())
    .bind(blake3_smt_sig_r8y.as_deref())
    .bind(blake3_smt_sig_s.as_deref())
    .execute(pool)
    .await
    .map_err(|e| format!("insert own_checkpoints: {e}"))?;

    if result.rows_affected() == 0 {
        // Conflict — a row with this (ledger_root, tree_size) already
        // exists. Return it instead of the (discarded) freshly-built one.
        // This path is rare under the serialized cron but is the
        // load-bearing defence for CKPT-1. A conflict means a row at this
        // (ledger_root, tree_size) must exist, so `Ok(None)` here is an
        // inconsistent state (e.g. the row was deleted between INSERT and
        // SELECT) — surface it as an explicit error rather than silently
        // reporting "no checkpoint".
        return match fetch_existing_for_snapshot(
            pool,
            &snap.shard_id,
            &ledger_root_dec,
            snap.snapshot_size,
        )
        .await?
        {
            Some(row) => {
                ensure_smt_root_reusable(&row, &blake3_subtree_root, bjj_key.is_some())?;
                Ok(Some(row))
            }
            None => Err(format!(
                "own_checkpoints INSERT hit ON CONFLICT for snapshot \
                 (shard_id={}, ledger_root={}, tree_size={}) but no surviving row could be \
                 re-fetched — inconsistent state (CKPT-1)",
                snap.shard_id, ledger_root_dec, snap.snapshot_size
            )),
        };
    }

    let (sig_r8x, sig_r8y, sig_s) = match sig_fields {
        Some((a, b, c)) => (Some(a), Some(b), Some(c)),
        None => (None, None, None),
    };
    Ok(Some(OwnCheckpointRow {
        id,
        format_version: i16::from(super::CHECKPOINT_FORMAT_VERSION),
        checkpoint_scope: Some(super::CHECKPOINT_SCOPE_SHARD.to_owned()),
        shard_id: Some(snap.shard_id),
        ledger_root: ledger_root_dec,
        tree_size: snap.snapshot_size,
        checkpoint_timestamp: now,
        authority_pubkey_hash: authority_hash_dec,
        authority_pubkey_x: Some(fr_to_decimal(&bjj_pubkey.x)),
        authority_pubkey_y: Some(fr_to_decimal(&bjj_pubkey.y)),
        sig_r8x,
        sig_r8y,
        sig_s,
        anchor_hash,
        groth16_proof,
        public_signals: public_signals_dec,
        ed25519_pubkey_hex,
        ed25519_signature_hex,
        transition_original_root,
        transition_leaf,
        transition_path,
        transition_sig_r8x,
        transition_sig_r8y,
        transition_sig_s,
        blake3_smt_root,
        blake3_smt_sig_r8x,
        blake3_smt_sig_r8y,
        blake3_smt_sig_s,
        // Pinned later, once, by `set_checkpoint_quorum_params` — a freshly
        // inserted row has not attempted quorum collection yet.
        checkpoint_quorum_threshold: None,
        checkpoint_quorum_signers: None,
    }))
}

/// Fetch a single row by id. Used by the admin bundle producer
/// (`GET /api/admin/checkpoints/{id}/bundle`); the row's BJJ sig +
/// Groth16 proof + Ed25519 sig are checked separately by the caller
/// and a missing field surfaces as `409 Conflict` rather than `404`.
/// Also used by `federation::checkpoint_cosign::collect_and_store_checkpoint_quorum`
/// (issue #1633) to target the exact row a gossip round pushed, rather than
/// independently re-deriving "latest gossipable" and risking a race against
/// the anchor cron inserting a newer row mid-round.
pub async fn fetch_by_id(pool: &PgPool, id: Uuid) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(
        "SELECT id, format_version, checkpoint_scope, shard_id,
                ledger_root, tree_size, checkpoint_timestamp,
                authority_pubkey_hash, sig_r8x, sig_r8y, sig_s,
                authority_pubkey_x, authority_pubkey_y,
                anchor_hash, groth16_proof, public_signals,
                ed25519_pubkey_hex, ed25519_signature_hex,
                transition_original_root, transition_leaf, transition_path, transition_sig_r8x,
                transition_sig_r8y, transition_sig_s,
                blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s,
                checkpoint_quorum_threshold, checkpoint_quorum_signers
         FROM own_checkpoints
         WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query own_checkpoint by id: {e}"))?;

    row.map(row_to_own_checkpoint).transpose()
}

/// All columns of `own_checkpoints`, as read back from the DB.
#[derive(sqlx::FromRow)]
struct CheckpointDbRow {
    id: Uuid,
    format_version: i16,
    checkpoint_scope: Option<String>,
    shard_id: Option<String>,
    ledger_root: String,
    tree_size: i64,
    checkpoint_timestamp: i64,
    authority_pubkey_hash: Option<String>,
    authority_pubkey_x: Option<String>,
    authority_pubkey_y: Option<String>,
    sig_r8x: Option<String>,
    sig_r8y: Option<String>,
    sig_s: Option<String>,
    anchor_hash: Vec<u8>,
    groth16_proof: Option<serde_json::Value>,
    public_signals: Option<serde_json::Value>,
    // Red-team C1 / migration 0042: Ed25519 leg of the checkpoint bundle.
    ed25519_pubkey_hex: Option<String>,
    ed25519_signature_hex: Option<String>,
    // ADR-0031 §2 / migration 0049: signed transition attestation.
    transition_original_root: Option<String>,
    transition_leaf: Option<String>,
    transition_path: Option<serde_json::Value>,
    transition_sig_r8x: Option<String>,
    transition_sig_r8y: Option<String>,
    transition_sig_s: Option<String>,
    // ADR-0044 / migration 0060: signed BLAKE3 SMT root attestation.
    blake3_smt_root: Option<String>,
    blake3_smt_sig_r8x: Option<String>,
    blake3_smt_sig_r8y: Option<String>,
    blake3_smt_sig_s: Option<String>,
    checkpoint_quorum_threshold: Option<i32>,
    checkpoint_quorum_signers: Option<serde_json::Value>,
}

/// Map a raw DB row into an [`OwnCheckpointRow`], enforcing the schema
/// invariants the gossip/anchor consumers rely on:
///   - `anchor_hash` must be exactly 32 bytes;
///   - `public_signals`, when present, MUST be a JSON array of strings —
///     a non-string element is rejected rather than silently dropped, since
///     a truncated signals vector would desync the Groth16 proof's public
///     inputs and yield a malformed gossip envelope. (`NULL` is allowed here:
///     sig-only / no-proof rows legitimately carry no signals. The
///     gossipable selector additionally filters `public_signals IS NOT NULL`.)
fn row_to_own_checkpoint(r: CheckpointDbRow) -> Result<OwnCheckpointRow, String> {
    if r.anchor_hash.len() != 32 {
        return Err(format!(
            "own_checkpoints.anchor_hash is {} bytes; expected 32 (schema invariant)",
            r.anchor_hash.len()
        ));
    }
    let mut anchor_hash = [0u8; 32];
    anchor_hash.copy_from_slice(&r.anchor_hash);

    let public_signals = match r.public_signals {
        None => None,
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                "own_checkpoints.public_signals is not a JSON array (schema invariant)".to_owned()
            })?;
            let mut out = Vec::with_capacity(arr.len());
            for (i, x) in arr.iter().enumerate() {
                let s = x.as_str().ok_or_else(|| {
                    format!(
                        "own_checkpoints.public_signals[{i}] is not a string (schema invariant)"
                    )
                })?;
                out.push(s.to_owned());
            }
            Some(out)
        }
    };

    Ok(OwnCheckpointRow {
        id: r.id,
        format_version: r.format_version,
        checkpoint_scope: r.checkpoint_scope,
        shard_id: r.shard_id,
        ledger_root: r.ledger_root,
        tree_size: r.tree_size,
        checkpoint_timestamp: r.checkpoint_timestamp,
        authority_pubkey_hash: r.authority_pubkey_hash,
        authority_pubkey_x: r.authority_pubkey_x,
        authority_pubkey_y: r.authority_pubkey_y,
        sig_r8x: r.sig_r8x,
        sig_r8y: r.sig_r8y,
        sig_s: r.sig_s,
        anchor_hash,
        groth16_proof: r.groth16_proof,
        public_signals,
        ed25519_pubkey_hex: r.ed25519_pubkey_hex,
        ed25519_signature_hex: r.ed25519_signature_hex,
        transition_original_root: r.transition_original_root,
        transition_leaf: r.transition_leaf,
        transition_path: r.transition_path,
        transition_sig_r8x: r.transition_sig_r8x,
        transition_sig_r8y: r.transition_sig_r8y,
        transition_sig_s: r.transition_sig_s,
        blake3_smt_root: r.blake3_smt_root,
        blake3_smt_sig_r8x: r.blake3_smt_sig_r8x,
        blake3_smt_sig_r8y: r.blake3_smt_sig_r8y,
        blake3_smt_sig_s: r.blake3_smt_sig_s,
        checkpoint_quorum_threshold: r.checkpoint_quorum_threshold,
        checkpoint_quorum_signers: r.checkpoint_quorum_signers,
    })
}

/// Fetch the most recent own_checkpoints row whose Groth16 proof, public
/// signals, and BJJ signature are all present — i.e. the latest gossipable
/// row. Federation's `build_own_checkpoint` reads this when the gossip loop
/// needs an envelope to push.
pub async fn fetch_latest_gossipable(pool: &PgPool) -> Result<Option<OwnCheckpointRow>, String> {
    // `public_signals IS NOT NULL` is required alongside `groth16_proof`: a
    // gossip envelope without the proof's public inputs cannot be verified by
    // peers, so such a row is not gossipable even though it carries a proof.
    let row: Option<CheckpointDbRow> = sqlx::query_as(
        "SELECT id, format_version, checkpoint_scope, shard_id,
                ledger_root, tree_size, checkpoint_timestamp,
                authority_pubkey_hash, sig_r8x, sig_r8y, sig_s,
                authority_pubkey_x, authority_pubkey_y,
                anchor_hash, groth16_proof, public_signals,
                ed25519_pubkey_hex, ed25519_signature_hex,
                transition_original_root, transition_leaf, transition_path, transition_sig_r8x,
                transition_sig_r8y, transition_sig_s,
                blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s,
                checkpoint_quorum_threshold, checkpoint_quorum_signers
         FROM own_checkpoints
         WHERE groth16_proof IS NOT NULL
           AND format_version = 2
           AND checkpoint_scope = 'shard'
           AND shard_id IS NOT NULL
           AND public_signals IS NOT NULL
           AND sig_r8x IS NOT NULL
           AND sig_r8y IS NOT NULL
           AND sig_s   IS NOT NULL
           AND authority_pubkey_hash IS NOT NULL
           AND authority_pubkey_x IS NOT NULL
           AND authority_pubkey_y IS NOT NULL
           AND transition_original_root IS NOT NULL
           AND transition_leaf IS NOT NULL
           AND transition_path IS NOT NULL
           AND transition_sig_r8x IS NOT NULL
           AND transition_sig_r8y IS NOT NULL
           AND transition_sig_s IS NOT NULL
         ORDER BY checkpoint_timestamp DESC
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query latest own_checkpoint: {e}"))?;

    row.map(row_to_own_checkpoint).transpose()
}

/// The most recent signed checkpoint for one shard (ADR-0021 Monitor API's
/// "get-sth" equivalent) — the newest `own_checkpoints` row carrying a BJJ
/// signature (`sig_r8x`/`sig_r8y`/`sig_s` all present), regardless of whether
/// a Groth16 proof was also generated for it (unlike
/// [`fetch_latest_gossipable`], a monitor cares about the newest *signed
/// root*, not the newest gossip-ready envelope).
pub async fn latest_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(
        "SELECT id, format_version, checkpoint_scope, shard_id,
                ledger_root, tree_size, checkpoint_timestamp,
                authority_pubkey_hash, sig_r8x, sig_r8y, sig_s,
                authority_pubkey_x, authority_pubkey_y,
                anchor_hash, groth16_proof, public_signals,
                ed25519_pubkey_hex, ed25519_signature_hex,
                transition_original_root, transition_leaf, transition_path, transition_sig_r8x,
                transition_sig_r8y, transition_sig_s,
                blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s,
                checkpoint_quorum_threshold, checkpoint_quorum_signers
         FROM own_checkpoints
         WHERE checkpoint_scope = $1
           AND shard_id = $2
           AND sig_r8x IS NOT NULL
           AND sig_r8y IS NOT NULL
           AND sig_s   IS NOT NULL
         ORDER BY checkpoint_timestamp DESC, id DESC
         LIMIT 1",
    )
    .bind(checkpoint_scope)
    .bind(shard_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query latest own_checkpoint for shard: {e}"))?;

    row.map(row_to_own_checkpoint).transpose()
}

/// Recent signed checkpoints for one shard, newest first, capped at `limit`
/// (ADR-0021 Monitor API's checkpoint-history listing). Same signedness
/// filter as [`latest_for_shard`].
pub async fn list_recent_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
    limit: i64,
) -> Result<Vec<OwnCheckpointRow>, String> {
    let rows: Vec<CheckpointDbRow> = sqlx::query_as(
        "SELECT id, format_version, checkpoint_scope, shard_id,
                ledger_root, tree_size, checkpoint_timestamp,
                authority_pubkey_hash, sig_r8x, sig_r8y, sig_s,
                authority_pubkey_x, authority_pubkey_y,
                anchor_hash, groth16_proof, public_signals,
                ed25519_pubkey_hex, ed25519_signature_hex,
                transition_original_root, transition_leaf, transition_path, transition_sig_r8x,
                transition_sig_r8y, transition_sig_s,
                blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s,
                checkpoint_quorum_threshold, checkpoint_quorum_signers
         FROM own_checkpoints
         WHERE checkpoint_scope = $1
           AND shard_id = $2
           AND sig_r8x IS NOT NULL
           AND sig_r8y IS NOT NULL
           AND sig_s   IS NOT NULL
         ORDER BY checkpoint_timestamp DESC, id DESC
         LIMIT $3",
    )
    .bind(checkpoint_scope)
    .bind(shard_id)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("query recent own_checkpoints for shard: {e}"))?;

    rows.into_iter().map(row_to_own_checkpoint).collect()
}

/// The most recent checkpoint for one shard carrying a **BLAKE3 SMT root
/// attestation** (ADR-0044) — i.e. `blake3_smt_root` and its BJJ signature
/// are all present, not just the Poseidon signature [`latest_for_shard`]
/// requires. The BLAKE3-proof-serving endpoint (`api::monitor::proof_blake3`)
/// serves a proof against this row's `blake3_smt_root`, so an unsigned or
/// pre-ADR-0044 checkpoint row is not a candidate.
pub async fn latest_smt_attestation_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(
        "SELECT id, format_version, checkpoint_scope, shard_id,
                ledger_root, tree_size, checkpoint_timestamp,
                authority_pubkey_hash, sig_r8x, sig_r8y, sig_s,
                authority_pubkey_x, authority_pubkey_y,
                anchor_hash, groth16_proof, public_signals,
                ed25519_pubkey_hex, ed25519_signature_hex,
                transition_original_root, transition_leaf, transition_path, transition_sig_r8x,
                transition_sig_r8y, transition_sig_s,
                blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s,
                checkpoint_quorum_threshold, checkpoint_quorum_signers
         FROM own_checkpoints
         WHERE checkpoint_scope = $1
           AND shard_id = $2
           AND blake3_smt_root     IS NOT NULL
           AND blake3_smt_sig_r8x IS NOT NULL
           AND blake3_smt_sig_r8y IS NOT NULL
           AND blake3_smt_sig_s   IS NOT NULL
         ORDER BY checkpoint_timestamp DESC, id DESC
         LIMIT 1",
    )
    .bind(checkpoint_scope)
    .bind(shard_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query latest smt-attested own_checkpoint for shard: {e}"))?;

    row.map(row_to_own_checkpoint).transpose()
}

/// The earliest signed checkpoint for one shard whose `tree_size` is at
/// least `min_tree_size` — i.e. the first checkpoint that could possibly
/// cover a leaf committed at that ordinal position (ADR-0021 MMD evidence).
/// Same signedness filter as [`latest_for_shard`]: an unsigned row is not a
/// published commitment a submitter could ever have relied on as evidence.
pub async fn first_covering_for_shard(
    pool: &PgPool,
    checkpoint_scope: &str,
    shard_id: &str,
    min_tree_size: i64,
) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(
        "SELECT id, format_version, checkpoint_scope, shard_id,
                ledger_root, tree_size, checkpoint_timestamp,
                authority_pubkey_hash, sig_r8x, sig_r8y, sig_s,
                authority_pubkey_x, authority_pubkey_y,
                anchor_hash, groth16_proof, public_signals,
                ed25519_pubkey_hex, ed25519_signature_hex,
                transition_original_root, transition_leaf, transition_path, transition_sig_r8x,
                transition_sig_r8y, transition_sig_s,
                blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s,
                checkpoint_quorum_threshold, checkpoint_quorum_signers
         FROM own_checkpoints
         WHERE checkpoint_scope = $1
           AND shard_id = $2
           AND tree_size >= $3
           AND sig_r8x IS NOT NULL
           AND sig_r8y IS NOT NULL
           AND sig_s   IS NOT NULL
         ORDER BY checkpoint_timestamp ASC, id ASC
         LIMIT 1",
    )
    .bind(checkpoint_scope)
    .bind(shard_id)
    .bind(min_tree_size)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query first covering own_checkpoint: {e}"))?;

    row.map(row_to_own_checkpoint).transpose()
}

/// Fetch an existing checkpoint for a given `(ledger_root, tree_size)`
/// snapshot, if one was already persisted. Used by [`build_and_persist`] to
/// dedup repeated cron ticks over an unchanged ledger snapshot.
async fn fetch_existing_for_snapshot(
    pool: &PgPool,
    shard_id: &str,
    ledger_root: &str,
    tree_size: i64,
) -> Result<Option<OwnCheckpointRow>, String> {
    let row: Option<CheckpointDbRow> = sqlx::query_as(
        "SELECT id, format_version, checkpoint_scope, shard_id,
                ledger_root, tree_size, checkpoint_timestamp,
                authority_pubkey_hash, sig_r8x, sig_r8y, sig_s,
                authority_pubkey_x, authority_pubkey_y,
                anchor_hash, groth16_proof, public_signals,
                ed25519_pubkey_hex, ed25519_signature_hex,
                transition_original_root, transition_leaf, transition_path, transition_sig_r8x,
                transition_sig_r8y, transition_sig_s,
                blake3_smt_root, blake3_smt_sig_r8x, blake3_smt_sig_r8y, blake3_smt_sig_s,
                checkpoint_quorum_threshold, checkpoint_quorum_signers
         FROM own_checkpoints
         WHERE format_version = 2
           AND checkpoint_scope = 'shard'
           AND shard_id = $1
           AND ledger_root = $2
           AND tree_size = $3
           AND dedup_enforced IS TRUE
         ORDER BY checkpoint_timestamp DESC
         LIMIT 1",
    )
    .bind(shard_id)
    .bind(ledger_root)
    .bind(tree_size)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("query existing own_checkpoint: {e}"))?;

    row.map(row_to_own_checkpoint).transpose()
}

/// Refuse to reuse a checkpoint row whose stored BLAKE3 subtree root is not the
/// one captured for this snapshot. Such a row was signed before the parser SMT
/// caught up (or before ADR-0044), so handing it to the anchoring path would
/// keep publishing a root that disagrees with the matched state.
///
/// This is an error rather than a re-sign: the row is already durable and may
/// be anchored, and a second signature over the same `(ledger_root, tree_size)`
/// with another SMT root would equivocate. The next ingest advances the
/// snapshot and yields a fresh row. A keyless build signs no SMT root, so there
/// an absent root is the expected state.
fn ensure_smt_root_reusable(
    row: &OwnCheckpointRow,
    captured_root: &[u8; 32],
    signs_smt_root: bool,
) -> Result<(), String> {
    let captured_hex = hex::encode(captured_root);
    match row.blake3_smt_root.as_deref() {
        Some(stored) if stored == captured_hex => Ok(()),
        None if !signs_smt_root => Ok(()),
        stored => Err(format!(
            "existing own_checkpoint {} for (shard_id={}, tree_size={}) stores BLAKE3 SMT root \
             {}, but the matched parser SMT root is {captured_hex}; refusing to reuse or re-sign it",
            row.id,
            row.shard_id.as_deref().unwrap_or("none"),
            row.tree_size,
            stored.unwrap_or("none"),
        )),
    }
}

/// Pin the M-of-N checkpoint-quorum parameters a row was co-signed under
/// (ADR-0033 "Producer — implemented"). One-shot: the `WHERE
/// checkpoint_quorum_threshold IS NULL` guard means a checkpoint's `(M, N)`
/// is set exactly once, on the first *viable* collection attempt (not the
/// first time threshold is satisfied) — see the ADR's "Why pin on first
/// attempt, not first success" section: reusing the pinned set is what lets
/// signatures accumulate across gossip rounds, since `checkpoint_quorum_message`
/// binds threshold + signer set into the signed digest, so a later env-var
/// change or trusted-peer-list edit cannot silently re-scope an
/// already-pinned checkpoint's quorum out from under its stored signatures.
/// Returns the number of rows updated (0 if the row was already pinned or
/// doesn't exist) so the caller can tell "pinned now" from "already pinned".
pub async fn set_checkpoint_quorum_params(
    pool: &PgPool,
    checkpoint_id: Uuid,
    threshold: u32,
    signers: &[crate::quorum::QuorumSigner],
) -> Result<u64, sqlx::Error> {
    // Fail closed: `QuorumSigner` is two plain strings, so this can't
    // realistically fail, but a silent `[]` fallback would pin `threshold >=
    // 1` against an empty signer set — an unsatisfiable quorum locked in by
    // the one-shot guard above. Propagate instead.
    let signers_json = serde_json::to_value(signers)
        .map_err(|e| sqlx::Error::Protocol(format!("serialize quorum signers: {e}")))?;
    let result = sqlx::query(
        "UPDATE own_checkpoints
            SET checkpoint_quorum_threshold = $1,
                checkpoint_quorum_signers = $2
          WHERE id = $3
            AND checkpoint_quorum_threshold IS NULL",
    )
    .bind(threshold as i32)
    .bind(signers_json)
    .bind(checkpoint_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

// ── Internal helpers ──────────────────────────────────────────────────

type SigTriple = (String, String, String); // (r8x, r8y, s) as decimal Fr

#[cfg(feature = "prover")]
async fn try_build_proof_and_sign(
    snap: &Snapshot,
    root_fr: Fr,
    bjj_key: &[u8; 32],
    bjj_pubkey: &BabyJubJubPubKey,
    proofs_dir: &Path,
    now_unix: i64,
) -> Result<(serde_json::Value, Vec<String>, SigTriple, String), String> {
    // Build the ExistenceWitness — same hex_to_fr / snapshot_path
    // shape `api::ingest::generate_existence_bundle` uses so a future
    // `/zk_bundle` query and a federation gossip render-from-the-same-row
    // would produce identical proofs.
    let leaf = hex_to_fr(&snap.original_root)?;
    let (path_elements, path_indices) = parse_snapshot_path(&snap.snapshot_path)?;
    let witness = crate::zk::witness::ExistenceWitness::new(
        root_fr,
        snap.snapshot_index as u64,
        snap.snapshot_size as u64,
        leaf,
        path_elements,
        path_indices,
    )
    .map_err(|e| format!("existence witness: {e}"))?;

    use crate::zk::Circuit;
    let circuit = Circuit::DocumentExistence;
    let wasm = circuit.wasm_path(proofs_dir);
    let r1cs = circuit.r1cs_path(proofs_dir);
    let zkey = circuit.ark_zkey_path(proofs_dir);
    for (label, path) in [("wasm", &wasm), ("r1cs", &r1cs), ("zkey", &zkey)] {
        if !path.exists() {
            return Err(format!(
                "document_existence {label} missing at {} — run `setup_circuits.sh`",
                path.display()
            ));
        }
    }

    let (proof, public_signals) = tokio::task::spawn_blocking(move || {
        crate::zk::prove::prove_existence(&witness, &wasm, &r1cs, &zkey)
    })
    .await
    .map_err(|e| format!("prove join: {e}"))?
    .map_err(|e| format!("prove existence: {e}"))?;
    let proof_json = crate::zk::proof::proof_to_snarkjs_json(&proof);
    let signals_dec: Vec<String> = public_signals.iter().map(fr_to_decimal).collect();

    let (sig, auth_hash) = sign_only(
        root_fr,
        bjj_key,
        bjj_pubkey,
        &snap.shard_id,
        snap.snapshot_size,
        now_unix,
    )?;
    Ok((proof_json, signals_dec, sig, auth_hash))
}

fn sign_only(
    root_fr: Fr,
    bjj_key: &[u8; 32],
    bjj_pubkey: &BabyJubJubPubKey,
    shard_id: &str,
    tree_size: i64,
    now_unix: i64,
) -> Result<(SigTriple, String), String> {
    if tree_size < 0 || now_unix < 0 {
        return Err("checkpoint tree size and timestamp must be non-negative".to_owned());
    }
    let auth_hash = bjj_pubkey
        .authority_hash()
        .map_err(|e| format!("pubkey authority_hash: {e}"))?;
    let msg = super::checkpoint_signing_message_v2(
        super::CHECKPOINT_SCOPE_SHARD,
        shard_id,
        &root_fr,
        tree_size,
        now_unix,
        &auth_hash,
    );
    let sig = crate::zk::witness::baby_jubjub::sign(bjj_key, msg)
        .map_err(|e| format!("BJJ sign checkpoint statement: {e}"))?;
    Ok((
        (
            fr_to_decimal(&sig.r8x),
            fr_to_decimal(&sig.r8y),
            fr_to_decimal(&sig.s),
        ),
        fr_to_decimal(&auth_hash),
    ))
}

#[derive(sqlx::FromRow)]
struct Snapshot {
    shard_id: String,
    content_hash: String,
    original_root: String,
    snapshot_root: String,
    snapshot_index: i64,
    snapshot_size: i64,
    snapshot_path: serde_json::Value,
    snapshot_sig: String,
}

struct CanonicalSnapshot {
    previous_root: Fr,
    path_json: serde_json::Value,
}

#[derive(sqlx::FromRow)]
struct SnapshotLeaf {
    snapshot_index: i64,
    original_root: String,
    record_type: String,
    record_id: String,
    version: i32,
    content_hash: String,
}

/// Rebuild the selected shard tip from its canonical ordered leaves, compare
/// every persisted witness field, and verify the ingest-time snapshot
/// signature before the root is checkpoint-signed or externally anchored.
///
/// Runs against a caller-supplied transaction (rather than the pool) so it
/// can share one REPEATABLE READ database snapshot with
/// [`shard_subtree_root_in_tx`] — see the call site in [`build_and_persist`]
/// for why that matters.
async fn validate_canonical_snapshot(
    tx: &mut sqlx::PgConnection,
    snap: &Snapshot,
    authority: &BabyJubJubPubKey,
) -> Result<Option<CanonicalSnapshot>, String> {
    use ark_ff::Zero;

    if snap.snapshot_size <= 0
        || snap.snapshot_index < 0
        || snap.snapshot_index != snap.snapshot_size - 1
    {
        return Err(
            "latest snapshot is not the canonical final leaf of a non-empty tree".to_owned(),
        );
    }

    let stored_rows: Vec<SnapshotLeaf> = sqlx::query_as(
        "SELECT snapshot_index, original_root, record_type, record_id, version, content_hash
           FROM ingest_records
          WHERE shard_id = $1
            AND snapshot_committed = TRUE
            AND snapshot_index IS NOT NULL
            AND original_root IS NOT NULL
          ORDER BY snapshot_index ASC",
    )
    .bind(&snap.shard_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| format!("load canonical snapshot leaves: {e}"))?;
    if stored_rows.len() != snap.snapshot_size as usize {
        return Err(format!(
            "snapshot_size={} but shard has {} committed indexed leaves; refusing mutable/incomplete witness",
            snap.snapshot_size,
            stored_rows.len()
        ));
    }

    let mut leaves = Vec::with_capacity(stored_rows.len());
    for (expected, row) in stored_rows.iter().enumerate() {
        if row.snapshot_index != expected as i64 {
            return Err(format!(
                "snapshot indices are not contiguous at position {expected} (stored {})",
                row.snapshot_index
            ));
        }
        leaves.push(hex_to_fr(&row.original_root)?);
    }
    let leaf = *leaves
        .last()
        .ok_or_else(|| "canonical snapshot leaf set is empty".to_owned())?;
    if leaf != hex_to_fr(&snap.original_root)? {
        return Err("selected snapshot original_root is not the canonical last leaf".to_owned());
    }

    let (rebuilt_root, rebuilt_path, rebuilt_indices, rebuilt_size) =
        crate::zk::snapshot::build_snapshot_path(
            &leaves[..leaves.len() - 1],
            leaf,
            snap.snapshot_index as u64,
        )
        .map_err(|e| format!("rebuild canonical snapshot: {e}"))?;
    if rebuilt_size != snap.snapshot_size as u64 || rebuilt_root != hex_to_fr(&snap.snapshot_root)?
    {
        return Err(
            "stored snapshot root/size does not match the canonical ordered ledger leaves"
                .to_owned(),
        );
    }

    let (stored_path, stored_indices) = parse_snapshot_path(&snap.snapshot_path)?;
    if stored_path != rebuilt_path || stored_indices != rebuilt_indices {
        return Err(
            "stored snapshot path does not match the canonical rebuilt append witness".to_owned(),
        );
    }

    let sig_json: serde_json::Value = serde_json::from_str(&snap.snapshot_sig)
        .map_err(|e| format!("snapshot_sig is not JSON: {e}"))?;
    if sig_json.get("alg").and_then(|value| value.as_str()) != Some("bjj-eddsa-poseidon") {
        return Err("snapshot_sig has an unsupported algorithm discriminator".to_owned());
    }
    let component = |name: &str| -> Result<Fr, String> {
        let value = sig_json
            .get(name)
            .and_then(|value| value.as_str())
            .ok_or_else(|| format!("snapshot_sig.{name} is missing"))?;
        hex_to_fr(value)
    };
    let signature = crate::zk::witness::baby_jubjub::BabyJubJubSignature {
        r8x: component("r8x")?,
        r8y: component("r8y")?,
        s: component("s")?,
    };
    // V1/V2 dispatch mirrors `olympus_crypto::ledger_snapshot::verify_snapshot`:
    // a stored `signed_at` selects the V2 (timestamped) signing digest; its
    // absence selects the legacy V1 digest. A present-but-non-integer value is
    // corruption and must fail, not silently fall back to V1.
    let message = match sig_json.get("signed_at") {
        None => crate::zk::snapshot::signing_digest(
            &snap.snapshot_root,
            &snap.original_root,
            snap.snapshot_index as u64,
            snap.snapshot_size as u64,
            &snap.content_hash,
            &snap.original_root,
        )
        .map_err(|e| format!("recompute snapshot signing digest: {e}"))?,
        Some(value) => {
            let signed_at = value
                .as_i64()
                .ok_or_else(|| "snapshot_sig.signed_at is not an integer".to_owned())?;
            crate::zk::snapshot::signing_digest_v2(
                &snap.snapshot_root,
                &snap.original_root,
                snap.snapshot_index as u64,
                snap.snapshot_size as u64,
                &snap.content_hash,
                &snap.original_root,
                signed_at,
            )
            .map_err(|e| format!("recompute snapshot signing digest (v2): {e}"))?
        }
    };
    if !crate::zk::witness::baby_jubjub::verify_signature(authority, &signature, message) {
        return Err(
            "ingest snapshot signature does not verify under the checkpoint authority".to_owned(),
        );
    }

    let previous_root = crate::zk::poseidon::compute_merkle_root(
        Fr::zero(),
        &rebuilt_path,
        &rebuilt_indices,
        crate::zk::poseidon::NODE_DOMAIN,
    )
    .map_err(|e| format!("derive previous snapshot root: {e}"))?;
    let path_json = serde_json::json!({
        "path_elements": rebuilt_path
            .iter()
            .copied()
            .map(crate::zk::chunk::fr_to_hex)
            .collect::<Vec<_>>(),
        "path_indices": rebuilt_indices,
    });
    if !parser_smt_matches_snapshot(tx, &snap.shard_id, &stored_rows).await? {
        return Ok(None);
    }

    Ok(Some(CanonicalSnapshot {
        previous_root,
        path_json,
    }))
}

/// File ingest commits Poseidon and the parser SMT separately. A database
/// snapshot may contain the first write by itself. Compare the actual leaves
/// before signing, since the bookkeeping flag can lag the SMT or be missing
/// on legacy records that already have a leaf.
async fn parser_smt_matches_snapshot(
    tx: &mut sqlx::PgConnection,
    shard_id: &str,
    rows: &[SnapshotLeaf],
) -> Result<bool, String> {
    use olympus_crypto::{record_key, smt::shard_record_key};

    let mut expected = HashMap::with_capacity(rows.len());
    for row in rows {
        let version = u64::try_from(row.version)
            .map_err(|_| "negative version in canonical snapshot record".to_owned())?;
        let identity = record_key(&row.record_type, &row.record_id, version);
        let key = shard_record_key(shard_id, &identity);
        let mut value_hash = [0; 32];
        hex::decode_to_slice(&row.content_hash, &mut value_hash)
            .map_err(|e| format!("invalid content hash in canonical snapshot record: {e}"))?;
        if expected.insert(key, value_hash).is_some() {
            return Err("duplicate parser SMT key in canonical snapshot".to_owned());
        }
    }

    // The primary-key range covers precisely the prefix whose root is signed.
    let first = shard_record_key(shard_id, &[0; 32]);
    let last = shard_record_key(shard_id, &[u8::MAX; 32]);
    let mut leaves = sqlx::query_as::<_, (Vec<u8>, Vec<u8>, String)>(
        "SELECT key, value_hash, shard_id FROM smt_leaves WHERE key >= $1 AND key <= $2",
    )
    .bind(first.as_slice())
    .bind(last.as_slice())
    .fetch(&mut *tx);
    while let Some((key, value_hash, stored_shard)) = leaves
        .try_next()
        .await
        .map_err(|e| format!("read parser SMT shard leaves: {e}"))?
    {
        if stored_shard != shard_id
            || expected
                .remove(key.as_slice())
                .is_none_or(|hash| hash.as_slice() != value_hash.as_slice())
        {
            return Ok(false);
        }
    }
    Ok(expected.is_empty())
}

/// Read the shard's BLAKE3 SMT subtree root against `tx`, so it observes the
/// same REPEATABLE READ database snapshot [`validate_canonical_snapshot`]
/// just read the canonical Poseidon leaf set against. Without this, a
/// concurrent `/ingest/files` commit landing between the two reads could sign
/// a BLAKE3 root reflecting a later state than the `(ledger_root, tree_size)`
/// this checkpoint asserts — breaking ADR-0044's "both attestations describe
/// one instant" property (found in review of PR #1631).
///
/// Use the same node address as `smt::PersistentSmt::shard_subtree_root`.
/// The selected snapshot is nonempty and its leaves were matched in this
/// transaction, so a missing depth-64 node is an error.
async fn shard_subtree_root_in_tx(
    tx: &mut sqlx::PgConnection,
    shard_id: &str,
) -> Result<[u8; 32], String> {
    let prefix = olympus_crypto::smt::shard_prefix(shard_id);
    let hash: Vec<u8> =
        sqlx::query_scalar("SELECT hash FROM smt_nodes WHERE depth = $1 AND path_bits = $2")
            .bind(olympus_crypto::smt::SHARD_PREFIX_BITS as i16)
            .bind(prefix.as_slice())
            .fetch_one(tx)
            .await
            .map_err(|e| format!("read nonempty BLAKE3 SMT shard subtree root: {e}"))?;
    hash.try_into()
        .map_err(|v: Vec<u8>| format!("smt_nodes.hash is {} bytes; expected 32", v.len()))
}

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

/// BJJ-EdDSA-sign a transition attestation's digest (reduced mod l) under the
/// authority key, returning `(r8x, r8y, s)` as canonical decimal `Fr` strings —
/// the same encoding the row's checkpoint signature uses, so offline verifiers
/// parse both legs with [`crate::zk::proof::parse_fr`].
fn sign_transition(
    bjj_key: &[u8; 32],
    attestation: &olympus_crypto::TransitionAttestation,
) -> Result<SigTriple, String> {
    let msg = digest_to_subgroup_scalar(&attestation.message());
    let sig = crate::zk::witness::baby_jubjub::sign(bjj_key, msg)
        .map_err(|e| format!("BJJ sign transition: {e}"))?;
    Ok((
        fr_to_decimal(&sig.r8x),
        fr_to_decimal(&sig.r8y),
        fr_to_decimal(&sig.s),
    ))
}

/// BJJ-EdDSA-sign an SMT root attestation's digest (reduced mod l) under the
/// authority key, returning `(r8x, r8y, s)` as canonical decimal `Fr` strings —
/// the same encoding the row's other checkpoint signatures use. See ADR-0044.
fn sign_smt_root(
    bjj_key: &[u8; 32],
    attestation: &olympus_crypto::SmtRootAttestation,
) -> Result<SigTriple, String> {
    let msg = digest_to_subgroup_scalar(&attestation.message());
    let sig = crate::zk::witness::baby_jubjub::sign(bjj_key, msg)
        .map_err(|e| format!("BJJ sign SMT root: {e}"))?;
    Ok((
        fr_to_decimal(&sig.r8x),
        fr_to_decimal(&sig.r8y),
        fr_to_decimal(&sig.s),
    ))
}

/// BJJ-EdDSA-sign a persistence-challenge answer (ADR-0031 §4), reduced mod l,
/// returning `(r8x, r8y, s)` as canonical decimal `Fr` strings — the same
/// encoding the checkpoint rows use. The digest, including the nonce and
/// status, comes from `olympus_crypto::persistence_challenge_message`.
#[cfg(feature = "federation")]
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
    if path.len() != crate::zk::witness::existence::DEPTH
        || indices.len() != crate::zk::witness::existence::DEPTH
    {
        return Err(format!(
            "append transition path must have depth {}",
            crate::zk::witness::existence::DEPTH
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

use crate::zk::proof::fr_to_decimal;
