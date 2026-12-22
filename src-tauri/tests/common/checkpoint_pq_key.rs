// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use std::sync::Arc;

// `common` and `checkpoint_pq_key` both load this file, because some test
// binaries include only one of them.
#[cfg(windows)]
#[path = "owner_only_acl.rs"]
#[allow(clippy::duplicate_mod)]
mod owner_only_acl;

// A public test fixture derived from three 32-byte seeds filled with 7.
pub(crate) fn checkpoint_signing_key() -> Arc<SlhDsaSigningKey> {
    let bytes = hex::decode("0707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707074869ea27fd42842bc5d1de568bd07f86555d6c04e203b81462b72c60f78613ab").unwrap();
    // Canonicalised directory: secret paths refuse intermediate links
    // (macOS tempdirs sit under the /var symlink), and the file must be
    // owner-only for the hardened loader.
    let directory = tempfile::tempdir().expect("temporary key directory");
    let base = std::fs::canonicalize(directory.path()).expect("canonical temp dir");
    let path = base.join("checkpoint-pq.key");
    std::fs::write(&path, bytes).expect("persist test signing key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod test key");
    }
    #[cfg(windows)]
    owner_only_acl::restrict_to_current_user(&path);
    Arc::new(
        olympus_tauri_lib::anchoring::checkpoint_pq::load_signing_key(&path)
            .expect("load the persisted test key"),
    )
}
