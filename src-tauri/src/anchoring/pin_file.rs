// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Small operator-owned files that must outlive a database restore.
//!
//! The retained revocation epoch (ADR-0052) and the checkpoint signing pins
//! are both one line of text kept outside the database. This module owns how
//! such a file is opened, checked, locked and replaced; its callers own what
//! the line means. `what` names the pin in every error.

use std::io::{Read, Write};
use std::path::Path;

use rand::RngCore;

/// Longest pin line read back. A longer file is cut here and fails to parse.
const MAX_PIN_BYTES: u64 = 1024;

/// Open the pin without following a link, then check and read that same
/// handle: a regular file the operator owns that nobody else can modify.
/// A missing file is `None`. The caller has already validated the protected
/// parent directory with [`validate_parent`] or [`ensure_directory`].
pub(crate) fn read(path: &Path, what: &str) -> Result<Option<String>, String> {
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
            return Err(format!("{what} is not a regular file"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{what} {}: {e}", path.display())),
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{what} {}: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("{what} {}: {e}", path.display()))?;
    #[cfg(windows)]
    super::safe_file::validate_pin_file(&file)
        .map_err(|e| format!("{what} must be operator-owned and not writable by others: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{what} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions or side effects.
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{what} must be operator-owned and not writable by group or others"
            ));
        }
    }
    let mut text = String::new();
    file.take(MAX_PIN_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| format!("{what} {}: {e}", path.display()))?;
    Ok(Some(text))
}

/// Check the pin's directory without creating it. `Ok(false)` means it does
/// not exist yet (no pin was ever published); any other state must be a
/// non-link directory that only the operator can modify.
pub(crate) fn validate_parent(path: &Path, what: &str) -> Result<bool, String> {
    let parent = dedicated_parent(path, what)?;
    let metadata = match std::fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{what} dir: {e}")),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!("{what} needs a dedicated non-link directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions or side effects.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err(format!(
                "{what} directory must be operator-owned and not writable by group or others"
            ));
        }
    }
    #[cfg(windows)]
    super::safe_file::validate_pin_directory(parent)
        .map_err(|e| format!("{what} needs a protected directory: {e}"))?;
    Ok(true)
}

/// Create the pin's directory if needed, then hold it to [`validate_parent`].
pub(crate) fn ensure_directory<'a>(path: &'a Path, what: &str) -> Result<&'a Path, String> {
    let parent = dedicated_parent(path, what)?;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(parent)
        .map_err(|e| format!("{what} dir: {e}"))?;
    if !validate_parent(path, what)? {
        return Err(format!("{what} dir: missing after creation"));
    }
    Ok(parent)
}

fn dedicated_parent<'a>(path: &'a Path, what: &str) -> Result<&'a Path, String> {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("{what} needs a dedicated directory"))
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

/// Replace the pin under a sidecar lock held across comparison, write, and
/// replacement. `decide` sees the current text and returns the new line, or
/// `None` to keep the file as it is.
/// Never remove the lock file: its identity must outlive each publication.
pub(crate) fn update(
    path: &Path,
    what: &str,
    decide: impl FnOnce(Option<&str>) -> Result<Option<String>, String>,
) -> Result<(), String> {
    let parent = ensure_directory(path, what)?;
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock = private_file_options()
        .create(true)
        .truncate(false)
        .open(lock_name)
        .map_err(|e| format!("{what} lock: {e}"))?;
    if !lock
        .metadata()
        .map_err(|e| format!("{what} lock: {e}"))?
        .is_file()
    {
        return Err(format!("{what} lock is not a regular file"));
    }
    lock.lock().map_err(|e| format!("{what} lock: {e}"))?;

    let Some(line) = decide(read(path, what)?.as_deref())? else {
        #[cfg(unix)]
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| format!("{what} directory sync: {e}"))?;
        return Ok(());
    };
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| format!("{what} nonce: {e}"))?;
    let tmp = parent.join(format!(".pin-{}.tmp", hex::encode(nonce)));
    let mut output = private_file_options()
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("{what} create: {e}"))?;
    let result = (|| {
        writeln!(output, "{line}")?;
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
    result.map_err(|e| format!("{what} publish: {e}"))
}
