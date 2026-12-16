// SPDX-License-Identifier: Apache-2.0

//! Desktop first-boot checkpoint/anchor key provisioning.
//!
//! Environment configuration remains authoritative for existing installs.
//! The desktop first-operator ceremony may create the two missing local
//! keys exactly once under `<app-data>/keys/`; existing files are validated
//! and reused, never overwritten or silently regenerated. If environment
//! and local provisioning name different authorities, resolution fails
//! closed instead of choosing one silently.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use rand::RngCore as _;
use zeroize::Zeroizing;

pub(crate) const CHECKPOINT_KEY_FILE: &str = "checkpoint-pq.key";
pub(crate) const ANCHOR_KEY_FILE: &str = "anchor-ed25519.key";

static DESKTOP_APP_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckpointProductionStatus {
    pub enabled: bool,
    pub disabled_reason: Option<String>,
}

static STATUS: Mutex<Option<CheckpointProductionStatus>> = Mutex::new(None);

pub(crate) fn set_desktop_app_data_dir(path: PathBuf) {
    if let Err(existing) = DESKTOP_APP_DATA_DIR.set(path.clone()) {
        if existing != path {
            tracing::error!(
                "desktop app-data directory already registered as {}; refusing {}",
                existing.display(),
                path.display()
            );
        }
    }
}

fn desktop_keys_dir() -> Option<PathBuf> {
    DESKTOP_APP_DATA_DIR.get().map(|dir| dir.join("keys"))
}

pub(crate) fn set_checkpoint_status(enabled: bool, disabled_reason: Option<String>) {
    if let Ok(mut status) = STATUS.lock() {
        *status = Some(CheckpointProductionStatus {
            enabled,
            disabled_reason,
        });
    }
}

pub(crate) fn checkpoint_production_status() -> CheckpointProductionStatus {
    if super::checkpoint_pq::local_public_key().is_some() {
        return CheckpointProductionStatus {
            enabled: true,
            disabled_reason: None,
        };
    }
    if let Ok(status) = STATUS.lock() {
        if let Some(status) = status.clone() {
            return status;
        }
    }
    match resolve_checkpoint_key_path() {
        Ok(Some(_)) => CheckpointProductionStatus {
            enabled: true,
            disabled_reason: None,
        },
        Ok(None) => CheckpointProductionStatus {
            enabled: false,
            disabled_reason: Some(
                "checkpoint production is disabled: no checkpoint PQ key is provisioned".to_owned(),
            ),
        },
        Err(reason) => CheckpointProductionStatus {
            enabled: false,
            disabled_reason: Some(reason),
        },
    }
}

fn local_checkpoint_path() -> Option<PathBuf> {
    desktop_keys_dir().map(|dir| dir.join(CHECKPOINT_KEY_FILE))
}

fn local_anchor_path() -> Option<PathBuf> {
    desktop_keys_dir().map(|dir| dir.join(ANCHOR_KEY_FILE))
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// Resolve the checkpoint PQ key path: explicit environment first, then the
/// desktop-provisioned file. Both naming different files is a conflict.
pub(crate) fn resolve_checkpoint_key_path() -> Result<Option<PathBuf>, String> {
    let local = local_checkpoint_path().filter(|path| path.exists());
    match std::env::var_os("OLYMPUS_CHECKPOINT_PQ_KEY_FILE") {
        Some(value) if value.is_empty() => Err(
            "checkpoint production is disabled: OLYMPUS_CHECKPOINT_PQ_KEY_FILE is empty".to_owned(),
        ),
        Some(value) => {
            let env_path = PathBuf::from(value);
            if let Some(local) = local {
                if !same_path(&env_path, &local) {
                    return Err(format!(
                        "checkpoint key configuration conflict: OLYMPUS_CHECKPOINT_PQ_KEY_FILE={} \
                         but a desktop-provisioned key exists at {}; refusing to choose an \
                         authority silently",
                        env_path.display(),
                        local.display()
                    ));
                }
            }
            Ok(Some(env_path))
        }
        None => Ok(local),
    }
}

fn parse_env_secret(name: &str) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    match std::env::var(name) {
        Ok(value) if value.trim().is_empty() => {
            Err(format!("{name} is set but empty; refusing to fall back"))
        }
        Ok(value) => {
            let value = Zeroizing::new(value);
            let decoded = Zeroizing::new(
                hex::decode(value.trim()).map_err(|_| format!("{name} must be 32-byte hex"))?,
            );
            let bytes: [u8; 32] = decoded
                .as_slice()
                .try_into()
                .map_err(|_| format!("{name} must be 32-byte hex"))?;
            Ok(Some(Zeroizing::new(bytes)))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{name} is set but is not valid UTF-8"))
        }
    }
}

fn read_local_anchor(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    super::safe_file::read_secret_file_exact::<32>(path)
        .map(|(bytes, _)| bytes)
        .map_err(|e| {
            format!(
                "desktop-provisioned anchor key {} refused: {e}; Olympus never \
                 auto-chmods or regenerates secret files",
                path.display()
            )
        })
}

/// Resolve the Ed25519 anchor signing key: dedicated environment key, then
/// the legacy ingest-key fallback, then the desktop-provisioned file.
/// Environment/local disagreement fails closed.
pub(crate) fn resolve_anchor_signing_key() -> Result<Option<ed25519_dalek::SigningKey>, String> {
    let local_path = local_anchor_path().filter(|path| path.exists());
    let local = local_path.as_deref().map(read_local_anchor).transpose()?;
    let env_anchor = parse_env_secret("OLYMPUS_ANCHOR_SIGN_KEY")?;
    let env_ingest = parse_env_secret("OLYMPUS_INGEST_SIGNING_KEY")?;

    if let Some(local) = &local {
        if let Some(env) = &env_anchor {
            if env.as_ref() != local.as_ref() {
                return Err(
                    "anchor key configuration conflict: OLYMPUS_ANCHOR_SIGN_KEY differs from \
                     the desktop-provisioned anchor key; refusing to choose an authority \
                     silently"
                        .to_owned(),
                );
            }
        } else if env_ingest.is_some() {
            return Err(
                "anchor key configuration conflict: OLYMPUS_INGEST_SIGNING_KEY is set while a \
                 desktop-provisioned dedicated anchor key exists; set \
                 OLYMPUS_ANCHOR_SIGN_KEY explicitly or remove the provisioned key"
                    .to_owned(),
            );
        }
    }

    let bytes = env_anchor.or(env_ingest).or(local);
    Ok(bytes.map(|bytes| ed25519_dalek::SigningKey::from_bytes(&bytes)))
}

#[derive(Default)]
struct EnvKeys {
    checkpoint_path: Option<PathBuf>,
    anchor: Option<Zeroizing<[u8; 32]>>,
    ingest: Option<Zeroizing<[u8; 32]>>,
}

fn env_keys() -> Result<EnvKeys, String> {
    let checkpoint_path = match std::env::var_os("OLYMPUS_CHECKPOINT_PQ_KEY_FILE") {
        Some(value) if value.is_empty() => {
            return Err("OLYMPUS_CHECKPOINT_PQ_KEY_FILE is set but empty".to_owned())
        }
        Some(value) => Some(PathBuf::from(value)),
        None => None,
    };
    Ok(EnvKeys {
        checkpoint_path,
        anchor: parse_env_secret("OLYMPUS_ANCHOR_SIGN_KEY")?,
        ingest: parse_env_secret("OLYMPUS_INGEST_SIGNING_KEY")?,
    })
}

fn ensure_keys_dir(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(format!(
                    "desktop keys path {} is not a real directory; refusing to provision",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = metadata.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "desktop keys directory {} has mode {mode:04o}; chmod 700 it before \
                         first-operator setup (Olympus does not auto-chmod existing paths)",
                        path.display()
                    ));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder
                .create(path)
                .map_err(|e| format!("create desktop keys directory {}: {e}", path.display()))
        }
        Err(error) => Err(format!(
            "inspect desktop keys directory {}: {error}",
            path.display()
        )),
    }
}

fn provision_anchor(path: &Path, checkpoint_path: &Path, env: &EnvKeys) -> Result<(), String> {
    if path.exists() {
        let local = read_local_anchor(path)?;
        if let Some(anchor) = &env.anchor {
            if anchor.as_ref() != local.as_ref() {
                return Err(
                    "anchor key configuration conflict: OLYMPUS_ANCHOR_SIGN_KEY differs from \
                     the desktop-provisioned anchor key"
                        .to_owned(),
                );
            }
        } else if env.ingest.is_some() {
            return Err(
                "anchor key configuration conflict: OLYMPUS_INGEST_SIGNING_KEY is set while a \
                 desktop-provisioned dedicated anchor key exists"
                    .to_owned(),
            );
        }
        return Ok(());
    }
    if env.anchor.is_some() || env.ingest.is_some() {
        // Existing environment-configured install: unchanged.
        return Ok(());
    }

    // Distinctness against every 32-byte quarter of the checkpoint PQ key.
    let (pq_bytes, _) = super::safe_file::read_secret_file_exact::<128>(checkpoint_path)
        .map_err(|e| format!("read checkpoint key for role distinctness: {e}"))?;
    loop {
        let mut candidate = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng
            .try_fill_bytes(candidate.as_mut())
            .map_err(|e| format!("anchor key generation randomness: {e}"))?;
        if pq_bytes.chunks_exact(32).any(|q| q == candidate.as_ref()) {
            continue;
        }
        super::safe_file::create_secret_file(path, &candidate, |persisted, _| {
            if persisted == candidate.as_ref() {
                Ok(())
            } else {
                Err("generated anchor key changed during write/readback".to_owned())
            }
        })
        .map_err(|e| format!("provision anchor key {}: {e}", path.display()))?;
        return Ok(());
    }
}

/// Provision (or validate existing) desktop checkpoint + anchor keys.
/// Returns the checkpoint PQ key ID hex for operator pinning/display.
pub fn provision_desktop_keys(app_data_dir: &Path) -> Result<String, String> {
    provision_desktop_keys_with_env(app_data_dir, &env_keys()?)
}

fn provision_desktop_keys_with_env(app_data_dir: &Path, env: &EnvKeys) -> Result<String, String> {
    set_desktop_app_data_dir(app_data_dir.to_path_buf());
    let keys_dir = app_data_dir.join("keys");
    ensure_keys_dir(&keys_dir)?;
    let local_checkpoint = keys_dir.join(CHECKPOINT_KEY_FILE);
    let local_anchor = keys_dir.join(ANCHOR_KEY_FILE);

    let checkpoint_path = if let Some(env_path) = &env.checkpoint_path {
        if local_checkpoint.exists() && !same_path(env_path, &local_checkpoint) {
            return Err(format!(
                "checkpoint key configuration conflict: OLYMPUS_CHECKPOINT_PQ_KEY_FILE={} \
                 but a desktop-provisioned key exists at {}",
                env_path.display(),
                local_checkpoint.display()
            ));
        }
        // Validate (and register role distinctness) without regenerating.
        super::checkpoint_pq::load_signing_key(env_path)?;
        env_path.clone()
    } else if local_checkpoint.exists() {
        super::checkpoint_pq::load_signing_key(&local_checkpoint)?;
        local_checkpoint.clone()
    } else {
        super::checkpoint_pq::generate_signing_key_file(&local_checkpoint, "checkpoint")?;
        local_checkpoint.clone()
    };

    provision_anchor(&local_anchor, &checkpoint_path, env)?;

    // Final validation through the same resolvers cron/bundle paths use.
    let key = super::checkpoint_pq::load_signing_key(&checkpoint_path)?;
    // Validate from the explicit inputs, not the process-global resolver:
    // the global app-data registration is first-writer-wins by design.
    if env.anchor.is_none() && env.ingest.is_none() {
        read_local_anchor(&local_anchor)?;
    }
    set_checkpoint_status(true, None);
    let public_key: [u8; 64] = key
        .public_key_bytes()
        .try_into()
        .map_err(|_| "checkpoint public key has unexpected length".to_owned())?;
    Ok(hex::encode(
        olympus_crypto::checkpoint_pq::checkpoint_pq_key_id(&public_key),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_app_data() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("create isolated app data directory");
        // macOS TMPDIR can start under /var, a symlink the key-file guard rejects.
        #[cfg(unix)]
        let path = directory
            .path()
            .canonicalize()
            .expect("resolve temp directory");
        #[cfg(not(unix))]
        let path = directory.path().to_path_buf();
        (directory, path)
    }

    #[test]
    fn provision_creates_owner_only_keys_and_reuses_without_regeneration() {
        let (_app_data, dir) = temp_app_data();
        let env = EnvKeys::default();
        let first = provision_desktop_keys_with_env(&dir, &env).unwrap();
        let checkpoint = dir.join("keys").join(CHECKPOINT_KEY_FILE);
        let anchor = dir.join("keys").join(ANCHOR_KEY_FILE);
        let checkpoint_bytes = std::fs::read(&checkpoint).unwrap();
        let anchor_bytes = std::fs::read(&anchor).unwrap();
        assert_eq!(checkpoint_bytes.len(), 128);
        assert_eq!(anchor_bytes.len(), 32);
        assert!(!checkpoint_bytes
            .chunks_exact(32)
            .any(|q| q == anchor_bytes.as_slice()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for path in [&checkpoint, &anchor] {
                assert_eq!(
                    std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            assert_eq!(
                std::fs::metadata(dir.join("keys"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        let second = provision_desktop_keys_with_env(&dir, &env).unwrap();
        assert_eq!(first, second, "existing authority must be reused");
        let conflict = EnvKeys {
            checkpoint_path: Some(dir.join("elsewhere.key")),
            ..Default::default()
        };
        let error = provision_desktop_keys_with_env(&dir, &conflict).unwrap_err();
        assert!(error.contains("configuration conflict"), "{error}");
        assert_eq!(std::fs::read(&checkpoint).unwrap(), checkpoint_bytes);
        assert_eq!(std::fs::read(&anchor).unwrap(), anchor_bytes);
    }

    #[test]
    fn provision_refuses_corrupt_existing_key_without_regenerating() {
        let (_app_data, dir) = temp_app_data();
        let keys = dir.join("keys");
        ensure_keys_dir(&keys).unwrap();
        let checkpoint = keys.join(CHECKPOINT_KEY_FILE);
        std::fs::write(&checkpoint, [7u8; 128]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&checkpoint, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let error = provision_desktop_keys_with_env(&dir, &EnvKeys::default()).unwrap_err();
        assert!(!error.is_empty());
        assert_eq!(std::fs::read(&checkpoint).unwrap(), vec![7u8; 128]);
    }
}
