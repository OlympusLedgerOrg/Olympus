// SPDX-License-Identifier: Apache-2.0

//! ADR-0052 revocation-epoch producer: append-only records + issuer-signed
//! monotonic epochs, with the retained pin kept outside the database.
//!
//! The credential row's `revoked_at`/`revoked_pq_signature` columns remain
//! as the revocation evidence a relying party re-verifies, but they are no
//! longer the state: clearing them (or restoring a pre-revocation snapshot)
//! cannot un-revoke, because the record and the signed epoch root still
//! contain the credential, and an epoch below the pin file refuses.
//!
//! Epoch advancement is serialized by a transaction advisory lock and the
//! set root always recomputes from the records table before signing — a
//! checkpoint/epoch must not sign a root the DB merely asserts (M3 rule).

use std::path::PathBuf;
use std::sync::Arc;

use olympus_crypto::revocation_epoch::{
    build_revocation_set, check_epoch_transition, genesis_epoch, prove_revocation,
    revocation_epoch_digest, sign_revocation_epoch, RevocationEpoch, RevocationPin,
    RevocationVerdict,
};
use olympus_crypto::sbt_pq::{sbt_pq_key_id, sbt_pq_revoke_message, SbtQuorumPolicy};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::smt::Proof;
use rand::RngCore;
use zeroize::Zeroizing;

use super::pq::CredentialPqWire;

/// Advisory-lock key serializing epoch advancement (arbitrary constant).
const EPOCH_LOCK: i64 = 0x4f4c_595f_5245_5631; // "OLY_REV1"

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct EpochRow {
    pub(crate) epoch: i64,
    pub(crate) prev_epoch_digest: Vec<u8>,
    pub(crate) set_root: Vec<u8>,
    pub(crate) revoked_count: i64,
    pub(crate) issued_at_unix: i64,
    pub(crate) epoch_digest: Vec<u8>,
    pub(crate) key_id: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

impl EpochRow {
    pub(crate) fn epoch(&self) -> Result<RevocationEpoch, String> {
        Ok(RevocationEpoch {
            epoch: u64::try_from(self.epoch).map_err(|_| "epoch out of range")?,
            prev_epoch_digest: to32(&self.prev_epoch_digest, "prev_epoch_digest")?,
            set_root: to32(&self.set_root, "set_root")?,
            revoked_count: u64::try_from(self.revoked_count)
                .map_err(|_| "revoked_count out of range")?,
            issued_at_unix: self.issued_at_unix,
        })
    }
}

fn to32(bytes: &[u8], what: &str) -> Result<[u8; 32], String> {
    bytes
        .try_into()
        .map_err(|_| format!("{what} must be 32 bytes"))
}

/// Where the retained epoch pin lives: outside the database, so a DB
/// snapshot restore rolls the epoch below it. Desktop app-data first,
/// then `OLYMPUS_DATA_DIR`, then the headless default data dir.
pub(crate) fn pin_path() -> PathBuf {
    if let Ok(path) = std::env::var("OLYMPUS_REVOCATION_PIN_FILE") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    if let Some(dir) = crate::anchoring::provisioning::desktop_app_data_dir() {
        return dir.join("keys").join("revocation-epoch.pin");
    }
    let data_dir = std::env::var_os("OLYMPUS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_dir()
                .unwrap_or_default()
                .join("olympus-data")
        });
    data_dir.join("keys").join("revocation-epoch.pin")
}

/// Read the retained pin. A missing file is no pin yet; a corrupt file is
/// an error — never silently treated as no pin.
pub(crate) fn read_pin() -> Result<Option<RevocationPin>, String> {
    let path = pin_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("revocation pin {}: {e}", path.display())),
    };
    let mut parts = text.split_whitespace();
    let epoch: u64 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or("revocation pin corrupt: epoch")?;
    let digest_hex = parts.next().ok_or("revocation pin corrupt: digest")?;
    if parts.next().is_some() {
        return Err("revocation pin corrupt: trailing data".to_string());
    }
    let digest = crate::anchoring::checkpoint_pq::decode_hex::<32>(digest_hex, "pin digest")?;
    Ok(Some(RevocationPin {
        epoch,
        epoch_digest: digest,
    }))
}

/// Advance the pin to a verified epoch. Monotonic: a lower epoch, or a
/// different digest at the same epoch, refuses. Owner-only, atomic rename.
pub(crate) fn advance_pin(pin: RevocationPin) -> Result<(), String> {
    if let Some(existing) = read_pin()? {
        if pin.epoch < existing.epoch {
            return Err("revocation_epoch_rollback_below_pin".to_string());
        }
        if pin.epoch == existing.epoch {
            if pin.epoch_digest != existing.epoch_digest {
                return Err("revocation_epoch_equivocation_at_pin".to_string());
            }
            return Ok(());
        }
    }
    let path = pin_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("revocation pin dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("pin.tmp");
    std::fs::write(
        &tmp,
        format!("{} {}\n", pin.epoch, hex::encode(pin.epoch_digest)),
    )
    .map_err(|e| format!("revocation pin write: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("revocation pin chmod: {e}"))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("revocation pin rename: {e}"))
}

async fn sign_epoch(
    key: Arc<SlhDsaSigningKey>,
    epoch: RevocationEpoch,
) -> Result<olympus_crypto::sbt_pq::SbtPqSignature, String> {
    tokio::task::spawn_blocking(move || {
        let mut randomizer = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(randomizer.as_mut())
            .map_err(|e| format!("epoch signing randomness: {e}"))?;
        sign_revocation_epoch(&key, &epoch, &randomizer).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("epoch signing task: {e}"))?
}

async fn load_records(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<Vec<([u8; 32], [u8; 32])>, String> {
    let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT commit_id, revoke_digest FROM sbt_revocation_records ORDER BY epoch",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| format!("revocation records: {e}"))?;
    rows.iter()
        .map(|(c, d)| Ok((to32(c, "commit_id")?, to32(d, "revoke_digest")?)))
        .collect()
}

async fn latest_epoch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<Option<EpochRow>, String> {
    sqlx::query_as("SELECT * FROM sbt_revocation_epochs ORDER BY epoch DESC LIMIT 1")
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| format!("revocation epochs: {e}"))
}

/// Insert one signed epoch over `records` (already including any new
/// record's leaf), chained to `prev`. The root recomputes here.
async fn insert_epoch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &Arc<SlhDsaSigningKey>,
    prev: Option<&EpochRow>,
    records: &[([u8; 32], [u8; 32])],
    issued_at_unix: i64,
) -> Result<EpochRow, String> {
    let key_id = sbt_pq_key_id(
        &key.public_key_bytes()
            .try_into()
            .map_err(|_| "credential key must be 64 bytes")?,
    );
    let tree = build_revocation_set(records).map_err(|e| e.to_string())?;
    let epoch = match prev {
        None => {
            let mut genesis = genesis_epoch(issued_at_unix);
            genesis.set_root =
                tree.shard_subtree_root(olympus_crypto::revocation_epoch::REVOCATION_SHARD_ID);
            genesis
        }
        Some(prev_row) => RevocationEpoch {
            epoch: u64::try_from(prev_row.epoch).map_err(|_| "epoch range")? + 1,
            prev_epoch_digest: to32(&prev_row.epoch_digest, "epoch_digest")?,
            set_root: tree
                .shard_subtree_root(olympus_crypto::revocation_epoch::REVOCATION_SHARD_ID),
            revoked_count: records.len() as u64,
            issued_at_unix,
        },
    };
    let prev_pair = match prev {
        None => None,
        Some(row) => Some((row.epoch()?, to32(&row.epoch_digest, "epoch_digest")?)),
    };
    check_epoch_transition(prev_pair.as_ref().map(|(e, d)| (e, d)), &epoch, records)
        .map_err(|reason| reason.to_string())?;
    let signed = sign_epoch(key.clone(), epoch).await?;
    let digest = revocation_epoch_digest(&epoch, &key_id);
    sqlx::query(
        "INSERT INTO sbt_revocation_epochs
            (epoch, prev_epoch_digest, set_root, revoked_count, issued_at_unix,
             epoch_digest, key_id, signature)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(i64::try_from(epoch.epoch).map_err(|_| "epoch range")?)
    .bind(epoch.prev_epoch_digest.as_slice())
    .bind(epoch.set_root.as_slice())
    .bind(i64::try_from(epoch.revoked_count).map_err(|_| "count range")?)
    .bind(epoch.issued_at_unix)
    .bind(digest.as_slice())
    .bind(key_id.as_slice())
    .bind(signed.signature.as_slice())
    .execute(&mut **tx)
    .await
    .map_err(|e| format!("insert revocation epoch: {e}"))?;
    Ok(EpochRow {
        epoch: i64::try_from(epoch.epoch).map_err(|_| "epoch range")?,
        prev_epoch_digest: epoch.prev_epoch_digest.to_vec(),
        set_root: epoch.set_root.to_vec(),
        revoked_count: i64::try_from(epoch.revoked_count).map_err(|_| "count range")?,
        issued_at_unix: epoch.issued_at_unix,
        epoch_digest: digest.to_vec(),
        key_id: key_id.to_vec(),
        signature: signed.signature,
    })
}

/// Ensure genesis + import of pre-ADR-0052 revoked rows, inside `tx`.
/// Imported rows must carry a verifying V2 revocation signature; a row
/// that does not verify refuses the whole import by name rather than
/// being silently dropped (which would resurrect it) or attested.
async fn ensure_epochs_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &Arc<SlhDsaSigningKey>,
    now_unix: i64,
) -> Result<EpochRow, String> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(EPOCH_LOCK)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("epoch lock: {e}"))?;
    let mut records = load_records(tx).await?;
    let mut latest = latest_epoch(tx).await?;
    if latest.is_none() {
        if !records.is_empty() {
            return Err("revocation records exist without epochs".to_string());
        }
        latest = Some(insert_epoch(tx, key, None, &records, now_unix).await?);
    }
    // Pre-epoch revoked rows not yet recorded.
    let pending: Vec<(
        String,
        String,
        Option<time::PrimitiveDateTime>,
        Option<sqlx::types::Json<CredentialPqWire>>,
        Option<i32>,
        Option<serde_json::Value>,
        Option<serde_json::Value>,
    )> = sqlx::query_as(
        "SELECT kc.id, kc.commit_id, kc.revoked_at, kc.revoked_pq_signature,
                kc.quorum_threshold, kc.quorum_pq_roster, kc.quorum_pq_approvals
           FROM key_credentials kc
          WHERE kc.revoked_at IS NOT NULL
            AND NOT EXISTS (
                SELECT 1 FROM sbt_revocation_records r
                 WHERE encode(r.commit_id, 'hex') = kc.commit_id)
          ORDER BY kc.revoked_at, kc.id",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| format!("pending revocations: {e}"))?;
    for (id, commit_hex, revoked_at, wire, threshold, roster, approvals) in pending {
        let revoked_at_unix = revoked_at
            .map(|t| t.assume_utc().unix_timestamp())
            .ok_or("revoked row without revoked_at")?;
        let policy: SbtQuorumPolicy =
            super::pq::policy_from_columns(threshold, roster.as_ref(), approvals.as_ref())
                .map_err(|reason| format!("import revocation {id}: {reason}"))?;
        let verified = super::pq::verify(
            &commit_hex,
            super::pq::Statement::Revoke {
                revoked_at_unix,
                policy: policy.clone(),
            },
            wire.as_deref(),
        );
        if !verified {
            return Err(format!(
                "revocation_epoch_import_unverified: credential {id} revoked columns \
                 do not carry a verifying V2 revocation signature"
            ));
        }
        let signed = wire
            .as_deref()
            .ok_or("revoked row without signature")?
            .decode()?;
        let commit_id =
            crate::anchoring::checkpoint_pq::decode_hex::<32>(&commit_hex, "commit_id")?;
        let digest = sbt_pq_revoke_message(
            olympus_crypto::sbt_pq::SBT_PQ_SUITE,
            &signed.key_id,
            &commit_id,
            revoked_at_unix,
            &policy,
        )
        .map_err(|e| e.to_string())?;
        records.push((commit_id, digest));
        let epoch_row = insert_epoch(tx, key, latest.as_ref(), &records, now_unix).await?;
        sqlx::query(
            "INSERT INTO sbt_revocation_records
                (commit_id, revoke_digest, credential_id, revoked_at_unix, epoch)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(commit_id.as_slice())
        .bind(digest.as_slice())
        .bind(&id)
        .bind(revoked_at_unix)
        .bind(epoch_row.epoch)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("insert revocation record: {e}"))?;
        latest = Some(epoch_row);
    }
    latest.ok_or_else(|| "no revocation epoch".to_string())
}

/// Public entry: ensure epochs exist (genesis + import), advance the pin.
pub(crate) async fn ensure_revocation_epochs(
    pool: &sqlx::PgPool,
    key: &Arc<SlhDsaSigningKey>,
) -> Result<EpochRow, String> {
    let mut tx = pool.begin().await.map_err(|e| format!("epoch tx: {e}"))?;
    let latest = ensure_epochs_tx(&mut tx, key, crate::time_compat::unix_now()).await?;
    tx.commit()
        .await
        .map_err(|e| format!("epoch commit: {e}"))?;
    advance_pin(RevocationPin {
        epoch: u64::try_from(latest.epoch).map_err(|_| "epoch range")?,
        epoch_digest: to32(&latest.epoch_digest, "epoch_digest")?,
    })?;
    Ok(latest)
}

/// Record a fresh revocation atomically with its epoch advance. Caller
/// updates the credential row in the same transaction via `tx`.
pub(crate) async fn record_revocation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &Arc<SlhDsaSigningKey>,
    credential_id: &str,
    commit_id: [u8; 32],
    revoke_digest: [u8; 32],
    revoked_at_unix: i64,
) -> Result<EpochRow, String> {
    let latest = ensure_epochs_tx(tx, key, revoked_at_unix).await?;
    let mut records = load_records(tx).await?;
    if records.iter().any(|(c, _)| *c == commit_id) {
        return Err("credential is already revoked".to_string());
    }
    records.push((commit_id, revoke_digest));
    let epoch_row = insert_epoch(tx, key, Some(&latest), &records, revoked_at_unix).await?;
    sqlx::query(
        "INSERT INTO sbt_revocation_records
            (commit_id, revoke_digest, credential_id, revoked_at_unix, epoch)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(commit_id.as_slice())
    .bind(revoke_digest.as_slice())
    .bind(credential_id)
    .bind(revoked_at_unix)
    .bind(epoch_row.epoch)
    .execute(&mut **tx)
    .await
    .map_err(|e| format!("insert revocation record: {e}"))?;
    Ok(epoch_row)
}

/// Judge one credential against the latest epoch, the retained pin, and a
/// proof built from the records table. Used by verify/auth enforcement.
pub(crate) async fn judge_credential(
    pool: &sqlx::PgPool,
    commit_id: &[u8; 32],
) -> Result<RevocationVerdict, String> {
    let latest: Option<EpochRow> =
        sqlx::query_as("SELECT * FROM sbt_revocation_epochs ORDER BY epoch DESC LIMIT 1")
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("revocation epochs: {e}"))?;
    let Some(row) = latest else {
        return Ok(RevocationVerdict::Unanchored {
            reason: "revocation_epoch_missing",
        });
    };
    let records: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT commit_id, revoke_digest FROM sbt_revocation_records ORDER BY epoch",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| format!("revocation records: {e}"))?;
    let records: Vec<([u8; 32], [u8; 32])> = records
        .iter()
        .map(|(c, d)| Ok((to32(c, "commit_id")?, to32(d, "revoke_digest")?)))
        .collect::<Result<_, String>>()?;
    let tree = build_revocation_set(&records).map_err(|e| e.to_string())?;
    let proof: Proof = prove_revocation(&tree, commit_id);
    let epoch = row.epoch()?;
    let key_id = to32(&row.key_id, "key_id")?;
    let Some(public_key) = super::pq::trusted_public_key(&key_id, epoch.issued_at_unix) else {
        return Ok(RevocationVerdict::Malformed {
            reason: "revocation_epoch_signature_invalid",
        });
    };
    let signature = olympus_crypto::sbt_pq::SbtPqSignature {
        key_id,
        signature: row.signature.clone(),
    };
    Ok(olympus_crypto::revocation_epoch::judge_revocation(
        &public_key,
        commit_id,
        Some(&epoch),
        Some(&signature),
        read_pin()?.as_ref(),
        Some(&proof),
    ))
}
