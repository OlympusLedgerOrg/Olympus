// SPDX-License-Identifier: Apache-2.0

//! Desktop first-boot checkpoint PQ key provisioning.
//!
//! Environment configuration remains authoritative for existing installs.
//! The desktop first-operator ceremony may create the missing local
//! checkpoint PQ key exactly once under `<app-data>/keys/`; an existing
//! file is validated and reused, never overwritten or silently
//! regenerated. If environment and local provisioning name different
//! authorities, resolution fails closed instead of choosing one silently.
//!
//! PQ-only cutover (ADR-0048 step-5 item 2, PR-3): no Ed25519 anchor key
//! is provisioned or resolved any more. A pre-cutover
//! `keys/anchor-ed25519.key` file and a set `OLYMPUS_ANCHOR_SIGN_KEY`
//! are inert: startup warns loudly, the value/file is never used to sign
//! anything, and the file is never auto-deleted (key material removal is
//! the operator's call).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub(crate) const CHECKPOINT_KEY_FILE: &str = "checkpoint-pq.key";
/// Pre-cutover Ed25519 anchor key file name. Retained only so startup can
/// warn that an existing file is retired and inert; never created, read
/// for signing, or deleted by Olympus.
pub(crate) const RETIRED_ANCHOR_KEY_FILE: &str = "anchor-ed25519.key";

static DESKTOP_APP_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckpointProductionStatus {
    pub enabled: bool,
    pub disabled_reason: Option<String>,
}

static STATUS: Mutex<Option<CheckpointProductionStatus>> = Mutex::new(None);

pub(crate) fn set_desktop_app_data_dir(path: PathBuf) {
    warn_retired_anchor_material(Some(&path));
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

/// Where freshness pins kept outside the database live by default: desktop
/// app-data, then `OLYMPUS_DATA_DIR`, then the headless default data dir.
pub(crate) fn retained_pin_dir() -> PathBuf {
    if let Some(keys) = desktop_keys_dir() {
        return keys;
    }
    std::env::var_os("OLYMPUS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_dir()
                .unwrap_or_default()
                .join("olympus-data")
        })
        .join("keys")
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

/// Warning for a set `OLYMPUS_ANCHOR_SIGN_KEY`: retired, ignored, never
/// used to sign. Pure so the wording is unit-testable.
pub(crate) fn retired_anchor_env_warning(env_set: bool) -> Option<String> {
    env_set.then(|| {
        "OLYMPUS_ANCHOR_SIGN_KEY is retired (PQ-only checkpoint cutover) and is          IGNORED: it signs nothing, and neither the ingest key nor any other          key falls back as an anchor signer. Unset it."
            .to_owned()
    })
}

/// Warning for a pre-cutover `anchor-ed25519.key` under `app_data_dir`:
/// inert, never read for signing, never auto-deleted. Existence only —
/// the file's contents are not inspected, so even a corrupt retired file
/// cannot block startup or provisioning.
pub(crate) fn retired_anchor_file_warning(app_data_dir: &Path) -> Option<String> {
    let path = app_data_dir.join("keys").join(RETIRED_ANCHOR_KEY_FILE);
    path.exists().then(|| {
        format!(
            "retired Ed25519 anchor key {} is inert (PQ-only checkpoint              cutover): Olympus never reads it for signing and never deletes              key material automatically; it is safe for the operator to remove",
            path.display()
        )
    })
}

/// Emit the retired-anchor warnings at most once per process each (env
/// and file separately, so an early env-only call cannot suppress the
/// later file warning once the app-data dir is known).
pub(crate) fn warn_retired_anchor_material(app_data_dir: Option<&Path>) {
    use std::sync::Once;
    static ENV_ONCE: Once = Once::new();
    static FILE_ONCE: Once = Once::new();
    if let Some(warning) =
        retired_anchor_env_warning(std::env::var_os("OLYMPUS_ANCHOR_SIGN_KEY").is_some())
    {
        ENV_ONCE.call_once(|| tracing::warn!("{warning}"));
    }
    if let Some(dir) = app_data_dir {
        if let Some(warning) = retired_anchor_file_warning(dir) {
            FILE_ONCE.call_once(|| tracing::warn!("{warning}"));
        }
    }
}

#[derive(Default)]
struct EnvKeys {
    checkpoint_path: Option<PathBuf>,
    /// `OLYMPUS_ANCHOR_SIGN_KEY` present (any value, even malformed): it
    /// is ignored with a warning, never parsed and never a startup or
    /// provisioning failure.
    anchor_env_set: bool,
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
        anchor_env_set: std::env::var_os("OLYMPUS_ANCHOR_SIGN_KEY").is_some(),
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

/// Provision (or validate existing) the desktop checkpoint PQ key — the
/// only key first-operator setup creates. Returns the checkpoint PQ key
/// ID hex for operator pinning/display.
pub fn provision_desktop_keys(app_data_dir: &Path) -> Result<String, String> {
    provision_desktop_keys_with_env(app_data_dir, &env_keys()?)
}

fn provision_desktop_keys_with_env(app_data_dir: &Path, env: &EnvKeys) -> Result<String, String> {
    set_desktop_app_data_dir(app_data_dir.to_path_buf());
    let keys_dir = app_data_dir.join("keys");
    ensure_keys_dir(&keys_dir)?;
    let local_checkpoint = keys_dir.join(CHECKPOINT_KEY_FILE);
    // Retired Ed25519 anchor material (file and/or env) is inert: warn
    // loudly, never read it, never delete it, never let it block setup.
    if let Some(warning) = retired_anchor_env_warning(env.anchor_env_set) {
        tracing::warn!("{warning}");
    }
    if let Some(warning) = retired_anchor_file_warning(app_data_dir) {
        tracing::warn!("{warning}");
    }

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

    // Final validation through the same loader the cron path uses.
    let key = super::checkpoint_pq::load_signing_key(&checkpoint_path)?;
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
    fn provision_creates_only_checkpoint_pq_key_and_reuses_without_regeneration() {
        let (_app_data, dir) = temp_app_data();
        let env = EnvKeys::default();
        let first = provision_desktop_keys_with_env(&dir, &env).unwrap();
        let checkpoint = dir.join("keys").join(CHECKPOINT_KEY_FILE);
        let retired_anchor = dir.join("keys").join(RETIRED_ANCHOR_KEY_FILE);
        let checkpoint_bytes = std::fs::read(&checkpoint).unwrap();
        assert_eq!(checkpoint_bytes.len(), 128);
        assert!(
            !retired_anchor.exists(),
            "PQ-only provisioning must not create an Ed25519 anchor key"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&checkpoint).unwrap().permissions().mode() & 0o777,
                0o600
            );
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
        assert!(!retired_anchor.exists());
        let conflict = EnvKeys {
            checkpoint_path: Some(dir.join("elsewhere.key")),
            ..Default::default()
        };
        let error = provision_desktop_keys_with_env(&dir, &conflict).unwrap_err();
        assert!(error.contains("configuration conflict"), "{error}");
        assert_eq!(std::fs::read(&checkpoint).unwrap(), checkpoint_bytes);

        // Pre-cutover anchor material is inert: a (even corrupt) retired
        // file plus a set anchor env var neither block provisioning nor
        // are read, regenerated, or deleted. (Same directory/key: the
        // process-global PQ registry refuses a second checkpoint identity
        // in one test process, so this cannot be a separate provision.)
        std::fs::write(&retired_anchor, b"not a key").unwrap();
        let retired_env = EnvKeys {
            anchor_env_set: true,
            ..Default::default()
        };
        let third = provision_desktop_keys_with_env(&dir, &retired_env).unwrap();
        assert_eq!(first, third);
        assert_eq!(
            std::fs::read(&retired_anchor).unwrap(),
            b"not a key",
            "retired anchor key material must be left exactly as found"
        );
    }

    /// Retired anchor material warns loudly: a (even corrupt) retired
    /// file and a set anchor env var both produce named warnings.
    #[test]
    fn retired_anchor_file_and_env_warn_loudly() {
        let (_app_data, dir) = temp_app_data();
        let keys = dir.join("keys");
        ensure_keys_dir(&keys).unwrap();
        let retired = keys.join(RETIRED_ANCHOR_KEY_FILE);
        std::fs::write(&retired, b"not a key").unwrap();

        let file_warning = retired_anchor_file_warning(&dir).expect("retired file must warn");
        assert!(file_warning.contains("inert"), "{file_warning}");
        assert!(file_warning.contains("never deletes"), "{file_warning}");
        assert!(
            file_warning.contains(RETIRED_ANCHOR_KEY_FILE),
            "{file_warning}"
        );
        let env_warning = retired_anchor_env_warning(true).expect("retired env must warn");
        assert!(
            env_warning.contains("OLYMPUS_ANCHOR_SIGN_KEY"),
            "{env_warning}"
        );
        assert!(env_warning.contains("IGNORED"), "{env_warning}");
        assert!(retired_anchor_env_warning(false).is_none());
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
