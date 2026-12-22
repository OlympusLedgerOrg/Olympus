// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Windows counterpart of `chmod 0600` / `0700` for test fixtures.
//!
//! Files under `%TEMP%` inherit its ACL, which may let other principals write
//! (sandbox tools add such grants). The production loaders refuse that, so a
//! fixture must drop inheritance rather than rely on the machine's `%TEMP%`.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Replace the inherited ACL of `path` with full control for the current user
/// only. Entries created later inside a directory inherit that same grant.
pub(crate) fn restrict_to_current_user(path: &Path) {
    // A SID needs no name lookup, so the grant cannot land on another account
    // that shares the user name.
    let inheritance = if path.is_dir() { "(OI)(CI)" } else { "" };
    let grant = format!("*{}:{inheritance}F", current_user_sid());
    let output = Command::new(system_tool("icacls.exe"))
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .output()
        .expect("run icacls");
    assert!(
        output.status.success(),
        "icacls could not restrict {}: {}{}",
        path.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn current_user_sid() -> String {
    let output = Command::new(system_tool("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("run whoami");
    // One CSV row: "domain\user","S-1-5-21-..."
    let row = String::from_utf8_lossy(&output.stdout);
    row.trim()
        .rsplit(',')
        .next()
        .map(|field| field.trim_matches('"'))
        .filter(|sid| output.status.success() && sid.starts_with("S-1-"))
        .unwrap_or_else(|| panic!("whoami returned no user SID: {row}"))
        .to_owned()
}

/// Full path, because Git Bash puts a different `whoami` first on `PATH`.
fn system_tool(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot is set on Windows"))
        .join("System32")
        .join(name)
}
