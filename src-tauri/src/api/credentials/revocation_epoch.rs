// SPDX-License-Identifier: Apache-2.0

//! ADR-0052 revocation-epoch producer: append-only records + issuer-signed
//! monotonic epochs, with the retained pin kept outside the database.
//!
//! This producer records and signs epochs and advances a local retained pin.
//! The stacked enforcement leg consumes the proof helper below.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use olympus_crypto::revocation_epoch::{
    build_revocation_set, next_revocation_epoch, prove_revocation, revocation_epoch_digest,
    sign_revocation_epoch, verify_revocation_epoch, RevocationEpoch, RevocationPin,
    RevocationVerdict, REASON_EPOCH_SIGNATURE, REASON_EQUIVOCATION, REASON_NO_EPOCH,
    REASON_ROLLBACK,
};
use olympus_crypto::sbt_pq::{
    sbt_pq_key_id, sbt_pq_revoke_message, SbtPqSignature, SbtQuorumPolicy,
};
use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use olympus_crypto::smt::SparseMerkleTree;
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
    /// Call only after the transaction which produced this row committed.
    pub(crate) fn log_committed_pin(&self) {
        tracing::info!(
            epoch = self.epoch,
            epoch_digest = %hex::encode(&self.epoch_digest),
            "revocation epoch committed"
        );
    }

    fn pin(&self) -> Result<RevocationPin, String> {
        Ok(RevocationPin {
            epoch: u64::try_from(self.epoch).map_err(|_| "epoch range")?,
            epoch_digest: to32(&self.epoch_digest, "epoch_digest")?,
        })
    }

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

/// Read the retained pin. A missing file (or a missing pin directory) is
/// no pin yet; a corrupt or unprotected one is an error — never silently
/// treated as no pin. Reading never creates the directory.
pub(crate) fn read_pin() -> Result<Option<RevocationPin>, String> {
    let path = pin_path();
    if !validate_pin_parent(&path)? {
        return Ok(None);
    }
    read_pin_at(&path)
}

/// Open the pin without following a link, then check and read that same
/// handle: a regular file the operator owns that nobody else can modify.
/// The caller has already validated the protected parent directory.
fn read_pin_at(path: &Path) -> Result<Option<RevocationPin>, String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open a raced-in link itself so the
        // handle check below refuses it instead of reading its target.
        options.custom_flags(0x0020_0000);
    }
    #[cfg(not(any(unix, windows)))]
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("revocation pin is not a regular file".to_owned());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("revocation pin {}: {e}", path.display())),
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("revocation pin {}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("revocation pin {}: {e}", path.display()))?;
    #[cfg(windows)]
    crate::anchoring::safe_file::validate_pin_file(&file).map_err(|e| {
        format!("revocation pin must be operator-owned and not writable by others: {e}")
    })?;
    if !meta.is_file() {
        return Err("revocation pin is not a regular file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions or side effects.
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
            return Err(
                "revocation pin must be operator-owned and not writable by group or others"
                    .to_owned(),
            );
        }
    }
    let mut text = String::new();
    file.take(256)
        .read_to_string(&mut text)
        .map_err(|e| format!("revocation pin {}: {e}", path.display()))?;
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

/// Check the pin's directory without creating it. `Ok(false)` means it does
/// not exist yet (no pin was ever published); any other state must be a
/// non-link directory that only the operator can modify.
fn validate_pin_parent(path: &Path) -> Result<bool, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("revocation pin needs a dedicated directory")?;
    let metadata = match std::fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("revocation pin dir: {e}")),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("revocation pin needs a dedicated non-link directory".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions or side effects.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err("revocation pin directory must be operator-owned and not writable by group or others".to_owned());
        }
    }
    #[cfg(windows)]
    crate::anchoring::safe_file::validate_pin_directory(parent)
        .map_err(|e| format!("revocation pin needs a protected directory: {e}"))?;
    Ok(true)
}

fn pin_directory(path: &Path) -> Result<&Path, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("revocation pin needs a dedicated directory")?;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(parent)
        .map_err(|e| format!("revocation pin dir: {e}"))?;
    if !validate_pin_parent(path)? {
        return Err("revocation pin dir: missing after creation".to_owned());
    }
    Ok(parent)
}

fn private_file_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

/// Hold the same sidecar lock across comparison, write, and replacement.
/// Never remove the lock file: its identity must outlive each publication.
fn advance_pin_at(path: &Path, pin: RevocationPin) -> Result<(), String> {
    advance_pin_at_checked(path, pin, None)
}

/// Recovery must not advance a pin which changed after ancestry validation.
fn advance_pin_at_checked(
    path: &Path,
    pin: RevocationPin,
    expected_base: Option<RevocationPin>,
) -> Result<(), String> {
    let parent = pin_directory(path)?;
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock = private_file_options()
        .create(true)
        .truncate(false)
        .open(lock_name)
        .map_err(|e| format!("revocation pin lock: {e}"))?;
    if !lock
        .metadata()
        .map_err(|e| format!("revocation pin lock: {e}"))?
        .is_file()
    {
        return Err("revocation pin lock is not a regular file".to_owned());
    }
    lock.lock()
        .map_err(|e| format!("revocation pin lock: {e}"))?;

    let existing = read_pin_at(path)?;
    if expected_base.is_some_and(|base| !pin_authenticates(existing.as_ref(), &base)) {
        return Err("revocation recovery: retained pin changed".to_owned());
    }
    if let Some(existing) = existing {
        if pin.epoch < existing.epoch {
            return Err("revocation_epoch_rollback_below_pin".to_owned());
        }
        if pin.epoch == existing.epoch {
            if pin.epoch_digest != existing.epoch_digest {
                return Err("revocation_epoch_equivocation_at_pin".to_owned());
            }
            #[cfg(unix)]
            std::fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| format!("revocation pin directory sync: {e}"))?;
            return Ok(());
        }
    }
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| format!("revocation pin nonce: {e}"))?;
    let tmp = parent.join(format!(".revocation-pin-{}.tmp", hex::encode(nonce)));
    let mut output = private_file_options()
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("revocation pin create: {e}"))?;
    let result = (|| {
        writeln!(output, "{} {}", pin.epoch, hex::encode(pin.epoch_digest))?;
        output.sync_all()?;
        drop(output);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok::<_, std::io::Error>(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("revocation pin publish: {e}"))
}

async fn publish_pin(row: &EpochRow) -> Result<(), String> {
    let pin = row.pin()?;
    tokio::task::spawn_blocking(move || advance_pin_at(&pin_path(), pin))
        .await
        .map_err(|e| format!("revocation pin task: {e}"))?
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
    through: Option<i64>,
) -> Result<Vec<([u8; 32], [u8; 32])>, String> {
    let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT commit_id, revoke_digest FROM sbt_revocation_records
        WHERE $1::bigint IS NULL OR epoch <= $1 ORDER BY epoch",
    )
    .bind(through)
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

type Records = Vec<([u8; 32], [u8; 32])>;

async fn lock_epochs(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(), String> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(EPOCH_LOCK)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("epoch lock: {e}"))?;
    Ok(())
}

fn bound_statement(row: &EpochRow) -> Result<(RevocationEpoch, RevocationPin, [u8; 32]), String> {
    let epoch = row.epoch()?;
    let pin = row.pin()?;
    let key_id = to32(&row.key_id, "key_id")?;
    if pin.epoch_digest != revocation_epoch_digest(&epoch, &key_id) {
        return Err("revocation_epoch_digest_mismatch".to_owned());
    }
    Ok((epoch, pin, key_id))
}

fn verify_record_set(
    epoch: &RevocationEpoch,
    records: &[([u8; 32], [u8; 32])],
) -> Result<(), String> {
    if epoch.revoked_count != records.len() as u64 {
        return Err("revocation_epoch_record_count_mismatch".to_owned());
    }
    if olympus_crypto::revocation_epoch::revocation_set_root(records).map_err(|e| e.to_string())?
        != epoch.set_root
    {
        return Err("revocation_epoch_record_root_mismatch".to_owned());
    }
    Ok(())
}

/// Authenticate the database head and the exact records that may be signed
/// forward. When the pin lags, verify the digest chain back to it and ensure
/// the pinned set is still present as an authenticated prefix of these rows.
async fn verified_head(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(Option<EpochRow>, Records), String> {
    let path = pin_path();
    pin_directory(&path)?;
    let retained = read_pin_at(&path)?;
    verified_head_from(tx, retained.as_ref(), None)
        .await
        .map_err(|e| e.to_string())
}

/// Why the database head could not be authenticated against the pin.
#[derive(Debug)]
enum HeadError {
    Rollback,
    Equivocation,
    Ancestry,
    Signature(String),
    Other(String),
}

impl std::fmt::Display for HeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rollback => f.write_str(REASON_ROLLBACK),
            Self::Equivocation => f.write_str(REASON_EQUIVOCATION),
            Self::Ancestry => f.write_str("revocation_epoch_ancestry_mismatch"),
            Self::Signature(detail) => write!(f, "{REASON_EPOCH_SIGNATURE}: {detail}"),
            Self::Other(detail) => f.write_str(detail),
        }
    }
}

impl From<String> for HeadError {
    fn from(detail: String) -> Self {
        Self::Other(detail)
    }
}

impl From<&str> for HeadError {
    fn from(detail: &str) -> Self {
        Self::Other(detail.to_owned())
    }
}

async fn verified_head_from(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    retained: Option<&RevocationPin>,
    recovery: Option<&RevocationPin>,
) -> Result<(Option<EpochRow>, Records), HeadError> {
    let latest = latest_epoch(tx).await?;
    let records = load_records(tx, None).await?;
    let Some(row) = latest else {
        if retained.is_some() {
            return Err(HeadError::Rollback);
        }
        if !records.is_empty() {
            return Err("revocation records exist without epochs".into());
        }
        return Ok((None, records));
    };
    let (epoch, head, key_id) = bound_statement(&row)?;
    if recovery.is_some() && !pin_authenticates(recovery, &head) {
        return Err("revocation recovery: evidence does not name the exact database head".into());
    }
    if let Some(pin) = retained {
        if head.epoch < pin.epoch {
            return Err(HeadError::Rollback);
        }
        if head.epoch == pin.epoch && head.epoch_digest != pin.epoch_digest {
            return Err(HeadError::Equivocation);
        }
    }
    match super::pq::trusted_public_key(&key_id, epoch.issued_at_unix) {
        Some(public) => verify_revocation_epoch(
            &public,
            &epoch,
            &SbtPqSignature {
                key_id,
                signature: row.signature.clone(),
            },
        )
        .map_err(|e| HeadError::Signature(e.to_string()))?,
        // The signer is no longer trusted (its pin was withdrawn, e.g. after
        // a key rotation or compromise). This node pinned this exact head
        // only after verifying it while the key was trusted, and the
        // digest equality above binds every field and the key ID, so the
        // retained pin still authenticates it. A trusted successor can then
        // chain the next epoch to it. Any head past the pin under a
        // withdrawn key is refused, except in explicit startup recovery
        // with an independently retained digest of that exact head.
        None if pin_authenticates(retained, &head) || pin_authenticates(recovery, &head) => {}
        None => return Err(HeadError::Signature("untrusted issuer".to_owned())),
    }
    verify_record_set(&epoch, &records)?;

    if let Some(pin) = retained.filter(|pin| pin.epoch < head.epoch) {
        let floor = i64::try_from(pin.epoch).map_err(|_| "retained epoch range")?;
        // No extra signatures are needed here: the verified head binds its
        // predecessor digest, and each recomputed digest binds the next link.
        let ancestors: Vec<EpochRow> = sqlx::query_as(
            "SELECT epoch, prev_epoch_digest, set_root, revoked_count,
                    issued_at_unix, epoch_digest, key_id, ''::bytea AS signature
               FROM sbt_revocation_epochs WHERE epoch >= $1 AND epoch < $2
              ORDER BY epoch DESC",
        )
        .bind(floor)
        .bind(row.epoch)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| format!("revocation epoch ancestry: {e}"))?;
        let mut expected = (head.epoch - 1, epoch.prev_epoch_digest);
        let mut matched = false;
        for ancestor in ancestors {
            let (statement, position, _) = bound_statement(&ancestor)?;
            if (position.epoch, position.epoch_digest) != expected {
                return Err(HeadError::Ancestry);
            }
            if position.epoch == pin.epoch {
                if position.epoch_digest != pin.epoch_digest {
                    return Err(HeadError::Equivocation);
                }
                let prefix = load_records(tx, Some(floor)).await?;
                verify_record_set(&statement, &prefix)?;
                // The second SQL read must not introduce evidence outside
                // the previously authenticated record set (READ COMMITTED).
                let authenticated: std::collections::HashSet<_> = records.iter().copied().collect();
                if prefix.iter().any(|record| !authenticated.contains(record)) {
                    return Err(HeadError::Ancestry);
                }
                matched = true;
                break;
            }
            expected = (position.epoch - 1, statement.prev_epoch_digest);
        }
        if !matched {
            return Err(HeadError::Ancestry);
        }
    }
    Ok((Some(row), records))
}

/// Whether the retained pin names exactly this head (epoch and digest), so
/// the head is authenticated without its signer's key.
fn pin_authenticates(retained: Option<&RevocationPin>, head: &RevocationPin) -> bool {
    retained.is_some_and(|pin| pin.epoch == head.epoch && pin.epoch_digest == head.epoch_digest)
}

/// Load validated prior state, creating genesis only for a genuinely new log.
/// The caller owns the epoch transaction lock.
async fn head_or_genesis(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &Arc<SlhDsaSigningKey>,
    now_unix: i64,
) -> Result<(EpochRow, Records), String> {
    let (head, records) = verified_head(tx).await?;
    let head = match head {
        Some(row) => row,
        None => insert_epoch(tx, key, None, &records, now_unix).await?,
    };
    Ok((head, records))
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
    if super::pq::trusted_public_key(&key_id, issued_at_unix).is_none() {
        return Err("revocation_epoch_signer_not_trusted".to_owned());
    }
    let prev_pair = match prev {
        None => None,
        Some(row) => Some((row.epoch()?, to32(&row.epoch_digest, "epoch_digest")?)),
    };
    // One tree build: checks the records extend `prev`'s authenticated set
    // by exactly the newest record, then derives the successor's root.
    let epoch = next_revocation_epoch(
        prev_pair.as_ref().map(|(e, d)| (e, d)),
        records,
        issued_at_unix,
    )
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

/// A pre-ADR-0052 revoked credential row awaiting import:
/// (id, commit_id hex, revoked_at, V2 revocation signature, quorum columns).
type PendingRevocation = (
    String,
    String,
    Option<time::PrimitiveDateTime>,
    Option<sqlx::types::Json<CredentialPqWire>>,
    Option<i32>,
    Option<serde_json::Value>,
    Option<serde_json::Value>,
);

/// Ensure genesis + import of pre-ADR-0052 revoked rows, inside `tx`.
/// Imported rows must carry a verifying V2 revocation signature; a row
/// that does not verify refuses the whole import by name rather than
/// being silently dropped (which would resurrect it) or attested.
async fn ensure_epochs_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &Arc<SlhDsaSigningKey>,
    now_unix: i64,
) -> Result<EpochRow, String> {
    lock_epochs(tx).await?;
    let (mut latest, mut records) = head_or_genesis(tx, key, now_unix).await?;
    // Pre-epoch revoked rows not yet recorded.
    let pending: Vec<PendingRevocation> = sqlx::query_as(
        "SELECT kc.id, kc.commit_id, kc.revoked_at, kc.revoked_pq_signature,
                kc.quorum_threshold, kc.quorum_pq_roster, kc.quorum_pq_approvals
           FROM key_credentials kc
          WHERE (kc.revoked_at IS NOT NULL OR kc.revoked_pq_signature IS NOT NULL)
            AND NOT EXISTS (
                SELECT 1 FROM sbt_revocation_records r
                 WHERE encode(r.commit_id, 'hex') = kc.commit_id)
          ORDER BY kc.revoked_at, kc.id",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| format!("pending revocations: {e}"))?;
    for (id, commit_hex, revoked_at, wire, threshold, roster, approvals) in pending {
        let unverified =
            |reason: &str| format!("revocation_epoch_import_unverified: credential {id}: {reason}");
        let revoked_at_unix = revoked_at
            .map(|t| t.assume_utc().unix_timestamp())
            .ok_or_else(|| unverified("revoked row without revoked_at"))?;
        let policy: SbtQuorumPolicy =
            super::pq::policy_from_columns(threshold, roster.as_ref(), approvals.as_ref())
                .map_err(unverified)?;
        let verified = super::pq::verify(
            &commit_hex,
            super::pq::Statement::Revoke {
                revoked_at_unix,
                policy: policy.clone(),
            },
            wire.as_deref(),
        );
        if !verified {
            return Err(unverified(
                "revoked columns do not carry a verifying V2 revocation signature",
            ));
        }
        let signed = wire
            .as_deref()
            .ok_or_else(|| unverified("revoked row without signature"))?
            .decode()
            .map_err(|e| unverified(&e))?;
        let commit_id = crate::anchoring::checkpoint_pq::decode_hex::<32>(&commit_hex, "commit_id")
            .map_err(|e| unverified(&e))?;
        let digest = sbt_pq_revoke_message(
            olympus_crypto::sbt_pq::SBT_PQ_SUITE,
            &signed.key_id,
            &commit_id,
            revoked_at_unix,
            &policy,
        )
        .map_err(|e| e.to_string())?;
        records.push((commit_id, digest));
        let epoch_row = insert_epoch(tx, key, Some(&latest), &records, now_unix).await?;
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
        latest = epoch_row;
    }
    Ok(latest)
}

const RECOVERY_PIN_ENV: &str = "OLYMPUS_REVOCATION_RECOVERY_PIN";

fn parse_recovery_pin(input: &str) -> Result<RevocationPin, String> {
    let (epoch_text, digest) = input
        .split_once(':')
        .ok_or("revocation recovery evidence must be <epoch>:<digest>")?;
    // Match PostgreSQL's signed epoch range. Require the same canonical
    // decimal and lowercase hex representations as our recovery runbook.
    let epoch = epoch_text
        .parse::<u64>()
        .ok()
        .filter(|epoch| *epoch <= i64::MAX as u64 && epoch.to_string() == epoch_text)
        .ok_or("revocation recovery evidence has an invalid epoch")?;
    let epoch_digest =
        crate::anchoring::checkpoint_pq::decode_hex::<32>(digest, "recovery digest")?;
    Ok(RevocationPin {
        epoch,
        epoch_digest,
    })
}

/// Startup only. The operator supplies an exact committed-head digest from
/// evidence kept outside the database; never derive it from the restored DB.
/// This cannot establish a new trust root or change trust in any signing key.
pub(crate) async fn recover_pin_if_configured(pool: &sqlx::PgPool) -> Result<(), String> {
    let value = match std::env::var(RECOVERY_PIN_ENV) {
        Err(std::env::VarError::NotPresent) => return Ok(()),
        Err(_) => return Err("revocation recovery evidence is not valid text".to_owned()),
        Ok(value) => value,
    };
    let expected = parse_recovery_pin(&value)?;
    recover_pin(pool, &pin_path(), expected).await
}

async fn recover_pin(
    pool: &sqlx::PgPool,
    path: &Path,
    expected: RevocationPin,
) -> Result<(), String> {
    let mut tx = pool.begin().await.map_err(|e| format!("epoch tx: {e}"))?;
    lock_epochs(&mut tx).await?;
    if !validate_pin_parent(path)? {
        return Err("revocation recovery requires the existing retained pin".to_owned());
    }
    let retained =
        read_pin_at(path)?.ok_or("revocation recovery requires the existing retained pin")?;
    if expected.epoch < retained.epoch
        || (expected.epoch == retained.epoch && !pin_authenticates(Some(&retained), &expected))
    {
        return Err("revocation recovery cannot replace or rewind the retained pin".to_owned());
    }
    let (row, _) = verified_head_from(&mut tx, Some(&retained), Some(&expected))
        .await
        .map_err(|e| e.to_string())?;
    if row.is_none() {
        return Err(REASON_NO_EPOCH.to_owned());
    }
    // The query held the same DB lock as all epoch writers. Recheck the
    // exact prior pin under the filesystem lock before replacing it.
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || advance_pin_at_checked(&path, expected, Some(retained)))
        .await
        .map_err(|e| format!("revocation recovery task: {e}"))??;
    tx.commit()
        .await
        .map_err(|e| format!("revocation recovery transaction: {e}"))?;
    tracing::info!(
        epoch = expected.epoch,
        epoch_digest = %hex::encode(expected.epoch_digest),
        "revocation pin recovered"
    );
    Ok(())
}

/// Legacy import and pin reconciliation used by the separate bootstrap and
/// verifier paths. Import is never a prerequisite for a fresh revoke.
pub(crate) async fn ensure_revocation_epochs(
    pool: &sqlx::PgPool,
    key: &Arc<SlhDsaSigningKey>,
) -> Result<EpochRow, String> {
    let mut tx = pool.begin().await.map_err(|e| format!("epoch tx: {e}"))?;
    let latest = ensure_epochs_tx(&mut tx, key, crate::time_compat::unix_now()).await?;
    tx.commit()
        .await
        .map_err(|e| format!("epoch commit: {e}"))?;
    reconcile_pin(pool, None).await?;
    Ok(latest)
}

/// Re-publish the newest authenticated *committed* head. Hold the DB lock
/// through publication so a delayed caller catches up rather than publishing
/// a stale snapshot. Retry-only reconciliation does not import or sign.
pub(crate) async fn reconcile_pin(
    pool: &sqlx::PgPool,
    credential: Option<(&str, &str)>,
) -> Result<bool, String> {
    let mut tx = pool.begin().await.map_err(|e| format!("epoch tx: {e}"))?;
    lock_epochs(&mut tx).await?;
    if let Some((id, commit_hex)) = credential {
        let commit_id = crate::anchoring::checkpoint_pq::decode_hex::<32>(commit_hex, "commit_id")?;
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sbt_revocation_records
                              WHERE credential_id = $1 AND commit_id = $2)",
        )
        .bind(id)
        .bind(commit_id.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("revocation record lookup: {e}"))?;
        if !recorded {
            return Ok(false);
        }
    }
    let (head, _) = verified_head(&mut tx).await?;
    let head = head.ok_or("revocation_epoch_missing")?;
    publish_pin(&head).await?;
    tx.commit()
        .await
        .map_err(|e| format!("pin reconciliation: {e}"))?;
    Ok(true)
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
    lock_epochs(tx).await?;
    let (latest, mut records) = head_or_genesis(tx, key, revoked_at_unix).await?;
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

/// The authenticated revocation state, loaded once and reused to judge any
/// number of credentials (one verify call, one scope lookup).
pub(crate) enum RevocationView {
    /// No verdict can be anchored; every credential judges to this.
    Unanchored(&'static str),
    /// Authentication of the head failed in a way that proves tampering.
    Malformed(&'static str),
    Anchored(Box<AnchoredView>),
}

/// An authenticated head that extends the retained pin, with its set.
pub(crate) struct AnchoredView {
    epoch: RevocationEpoch,
    signature: SbtPqSignature,
    /// `None` when the head's signer is no longer trusted and the retained
    /// pin, which equals the head, is what authenticates it.
    public_key: Option<[u8; 64]>,
    pin: RevocationPin,
    tree: SparseMerkleTree,
}

impl RevocationView {
    /// Read-only load for the verify and scope paths: no import, no signing,
    /// no epoch lock. The head must extend the retained pin (same checks
    /// the producer applies); a newer head is pinned *before* it is used,
    /// so the floor never trails a verdict this node has already given.
    pub(crate) async fn load(pool: &sqlx::PgPool) -> Self {
        let retained = match read_pin() {
            Ok(pin) => pin,
            Err(error) => {
                tracing::warn!(%error, "revocation pin unreadable; judging unanchored");
                return Self::Unanchored("revocation_pin_unreadable");
            }
        };
        let Ok(mut tx) = pool.begin().await else {
            return Self::Unanchored("revocation_epoch_unverified");
        };
        // One snapshot for head, records and ancestry.
        if sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .is_err()
        {
            return Self::Unanchored("revocation_epoch_unverified");
        }
        let head = verified_head_from(&mut tx, retained.as_ref(), None).await;
        let _ = tx.rollback().await;
        let (row, records) = match head {
            Ok((Some(row), records)) => (row, records),
            Ok((None, _)) => return Self::Unanchored(REASON_NO_EPOCH),
            Err(HeadError::Rollback) => return Self::Unanchored(REASON_ROLLBACK),
            Err(HeadError::Equivocation) => return Self::Malformed(REASON_EQUIVOCATION),
            Err(HeadError::Signature(error)) => {
                tracing::warn!(%error, "revocation epoch signature rejected");
                return Self::Malformed(REASON_EPOCH_SIGNATURE);
            }
            Err(HeadError::Ancestry) => {
                return Self::Malformed("revocation_epoch_ancestry_mismatch")
            }
            Err(HeadError::Other(error)) => {
                tracing::warn!(%error, "revocation epoch head could not be verified");
                return Self::Unanchored("revocation_epoch_unverified");
            }
        };
        let Ok((epoch, pin, key_id)) = bound_statement(&row) else {
            return Self::Unanchored("revocation_epoch_unverified");
        };
        // verified_head_from established trust in this key, or found the
        // head equal to the retained pin. Re-check rather than assume, so a
        // trust change between the two reads cannot skip both checks.
        let public_key = super::pq::trusted_public_key(&key_id, epoch.issued_at_unix);
        if public_key.is_none() && !pin_authenticates(retained.as_ref(), &pin) {
            return Self::Malformed(REASON_EPOCH_SIGNATURE);
        }
        if retained.is_none_or(|p| p.epoch < pin.epoch) {
            let published = tokio::task::spawn_blocking(move || advance_pin_at(&pin_path(), pin))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r);
            if let Err(error) = published {
                tracing::warn!(%error, "revocation pin could not be advanced; judging unanchored");
                return Self::Unanchored("revocation_pin_unavailable");
            }
        }
        let Ok(tree) = build_revocation_set(&records) else {
            return Self::Unanchored("revocation_epoch_unverified");
        };
        Self::Anchored(Box::new(AnchoredView {
            epoch,
            signature: SbtPqSignature {
                key_id,
                signature: row.signature,
            },
            public_key,
            pin,
            tree,
        }))
    }

    /// Judge one credential against this view.
    pub(crate) fn judge(&self, commit_id: &[u8; 32]) -> RevocationVerdict {
        match self {
            Self::Unanchored(reason) => RevocationVerdict::Unanchored { reason },
            Self::Malformed(reason) => RevocationVerdict::Malformed { reason },
            Self::Anchored(view) => match &view.public_key {
                Some(public_key) => olympus_crypto::revocation_epoch::judge_revocation(
                    public_key,
                    commit_id,
                    Some(&view.epoch),
                    Some(&view.signature),
                    Some(&view.pin),
                    Some(&prove_revocation(&view.tree, commit_id)),
                ),
                None => judge_pinned(view, commit_id),
            },
        }
    }
}

/// Judge against a head the retained pin authenticates (its signer is no
/// longer trusted). The set was checked against the head's root when the
/// view loaded; the root is checked again so a mismatch fails closed.
fn judge_pinned(view: &AnchoredView, commit_id: &[u8; 32]) -> RevocationVerdict {
    if view
        .tree
        .shard_subtree_root(olympus_crypto::revocation_epoch::REVOCATION_SHARD_ID)
        != view.epoch.set_root
    {
        return RevocationVerdict::Malformed {
            reason: olympus_crypto::revocation_epoch::REASON_PROOF_ROOT,
        };
    }
    let (epoch, set_root) = (view.epoch.epoch, view.epoch.set_root);
    match prove_revocation(&view.tree, commit_id) {
        olympus_crypto::smt::Proof::Existence(_) => RevocationVerdict::Revoked { epoch, set_root },
        olympus_crypto::smt::Proof::NonExistence(_) => {
            RevocationVerdict::NotRevokedAsOf { epoch, set_root }
        }
    }
}

/// Judge one credential: load the authenticated view, then judge against it.
/// Callers judging several credentials load one view and reuse it.
pub(crate) async fn judge_credential(
    pool: &sqlx::PgPool,
    commit_id: &[u8; 32],
) -> RevocationVerdict {
    RevocationView::load(pool).await.judge(commit_id)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn pin(epoch: u64, digest: u8) -> RevocationPin {
        RevocationPin {
            epoch,
            epoch_digest: [digest; 32],
        }
    }

    #[test]
    fn only_the_exact_pinned_head_is_authenticated_without_its_signer() {
        let head = pin(3, 7);
        assert!(pin_authenticates(Some(&pin(3, 7)), &head));
        assert!(
            !pin_authenticates(None, &head),
            "no pin authenticates nothing"
        );
        assert!(
            !pin_authenticates(Some(&pin(2, 7)), &head),
            "a head past the pin needs its signer"
        );
        assert!(
            !pin_authenticates(Some(&pin(3, 8)), &head),
            "same epoch, other digest is equivocation, not a match"
        );
    }

    #[test]
    fn recovery_evidence_and_pin_compare_are_strict() {
        let digest = "ab".repeat(32);
        let parsed = parse_recovery_pin(&format!("2:{digest}")).unwrap();
        assert_eq!(parsed.epoch, 2);
        assert_eq!(parsed.epoch_digest, [0xab; 32]);
        assert_eq!(
            parse_recovery_pin(&format!("02:{digest}")).unwrap_err(),
            "revocation recovery evidence has an invalid epoch"
        );
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("epoch.pin");
        let old = pin(1, 1);
        advance_pin_at(&path, old).unwrap();
        advance_pin_at(&path, pin(2, 2)).unwrap();
        assert_eq!(
            advance_pin_at_checked(&path, pin(3, 3), Some(old)).unwrap_err(),
            "revocation recovery: retained pin changed"
        );
        assert!(pin_authenticates(
            read_pin_at(&path).unwrap().as_ref(),
            &pin(2, 2)
        ));
    }

    /// Run against a fresh disposable database. No trust env vars or old
    /// public key are installed: only the exact digest retained independently.
    #[tokio::test]
    #[ignore = "requires a fresh disposable OLYMPUS_TEST_PG_URL"]
    async fn exact_recovery_evidence_repairs_pin_after_signer_withdrawal() {
        let url = std::env::var("OLYMPUS_TEST_PG_URL").expect("disposable PostgreSQL URL");
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::raw_sql(include_str!(
            "../../../../migrations/0084_sbt_revocation_epochs.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("epoch.pin");
        let old_key = Arc::new(SlhDsaSigningKey::from_seeds(
            &[41; 32], &[42; 32], &[43; 32],
        ));
        let mut tx = pool.begin().await.unwrap();
        let commit_id = [44; 32];
        let revoke_digest = [45; 32];
        let records = [(commit_id, revoke_digest)];
        let key_id = sbt_pq_key_id(&old_key.public_key_bytes().try_into().unwrap());
        let genesis = next_revocation_epoch(None, &[], 1).unwrap();
        let genesis_digest = revocation_epoch_digest(&genesis, &key_id);
        let next = next_revocation_epoch(Some((&genesis, &genesis_digest)), &records, 2).unwrap();
        let next_digest = revocation_epoch_digest(&next, &key_id);
        // Build genuine signed history as it existed before withdrawal,
        // without adding this test key to the process-global trust store.
        for (epoch, digest) in [(genesis, genesis_digest), (next, next_digest)] {
            let signed = sign_epoch(old_key.clone(), epoch).await.unwrap();
            sqlx::query(
                "INSERT INTO sbt_revocation_epochs
                   (epoch, prev_epoch_digest, set_root, revoked_count, issued_at_unix,
                    epoch_digest, key_id, signature) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
            )
            .bind(epoch.epoch as i64)
            .bind(epoch.prev_epoch_digest.as_slice())
            .bind(epoch.set_root.as_slice())
            .bind(epoch.revoked_count as i64)
            .bind(epoch.issued_at_unix)
            .bind(digest.as_slice())
            .bind(key_id.as_slice())
            .bind(signed.signature)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO sbt_revocation_records
             (commit_id, revoke_digest, credential_id, revoked_at_unix, epoch)
             VALUES ($1, $2, 'test-credential', 2, 1)",
        )
        .bind(commit_id.as_slice())
        .bind(revoke_digest.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let retained = RevocationPin {
            epoch: 0,
            epoch_digest: genesis_digest,
        };
        let exact_evidence = RevocationPin {
            epoch: 1,
            epoch_digest: next_digest,
        };
        drop(old_key); // not installed in the node's trust configuration
        assert_eq!(
            recover_pin(&pool, &path, exact_evidence).await.unwrap_err(),
            "revocation recovery requires the existing retained pin"
        );
        assert!(!path.exists(), "recovery cannot initialize trust");
        advance_pin_at(&path, retained).unwrap();
        let mut tx = pool.begin().await.unwrap();
        let Err(HeadError::Signature(reason)) =
            verified_head_from(&mut tx, Some(&retained), None).await
        else {
            panic!(
                "a newer head cannot be accepted without its withdrawn signer or recovery evidence"
            );
        };
        assert_eq!(reason, "untrusted issuer");
        tx.rollback().await.unwrap();

        assert_eq!(
            recover_pin(&pool, &path, pin(exact_evidence.epoch, 0))
                .await
                .unwrap_err(),
            "revocation recovery: evidence does not name the exact database head"
        );
        assert!(pin_authenticates(
            read_pin_at(&path).unwrap().as_ref(),
            &retained
        ));
        recover_pin(&pool, &path, exact_evidence).await.unwrap();
        assert!(pin_authenticates(
            read_pin_at(&path).unwrap().as_ref(),
            &exact_evidence
        ));

        let mut tx = pool.begin().await.unwrap();
        let (head, actual_records) = verified_head_from(&mut tx, Some(&exact_evidence), None)
            .await
            .unwrap();
        assert_eq!(head.unwrap().epoch, 1);
        assert_eq!(actual_records, records);
        tx.rollback().await.unwrap();
    }

    #[test]
    fn pin_existing_directory_mode_is_preserved() {
        let base = tempfile::tempdir().expect("temporary pin directory");
        let parent = base.path().join("existing");
        std::fs::create_dir(&parent).expect("existing directory");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = parent.join("epoch.pin");
        advance_pin_at(&path, pin(1, 1)).expect("secure existing directory");
        assert_eq!(
            parent.metadata().unwrap().permissions().mode() & 0o777,
            0o755
        );
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(advance_pin_at(&path, pin(2, 2))
            .unwrap_err()
            .contains("not writable by group or others"));
        assert_eq!(
            parent.metadata().unwrap().permissions().mode() & 0o777,
            0o775
        );
    }

    #[test]
    fn concurrent_publishers_cannot_lower_the_pin() {
        let base = tempfile::tempdir().expect("temporary pin directory");
        let path = base.path().join("keys").join("epoch.pin");
        advance_pin_at(&path, pin(0, 0)).expect("genesis pin");
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let older = scope.spawn(|| {
                barrier.wait();
                if let Err(reason) = advance_pin_at(&path, pin(1, 1)) {
                    assert_eq!(reason, "revocation_epoch_rollback_below_pin");
                }
            });
            barrier.wait();
            advance_pin_at(&path, pin(2, 2)).expect("newest pin");
            older.join().expect("other publisher");
        });
        assert_eq!(read_pin_at(&path).unwrap().unwrap().epoch, 2);
        assert_eq!(
            advance_pin_at(&path, pin(2, 3)).unwrap_err(),
            "revocation_epoch_equivocation_at_pin"
        );
    }
}
