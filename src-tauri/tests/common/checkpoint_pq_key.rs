// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use olympus_crypto::signature_envelope::SlhDsaSigningKey;
use std::sync::Arc;

// A public test fixture derived from three 32-byte seeds filled with 7.
pub(crate) fn checkpoint_signing_key() -> Arc<SlhDsaSigningKey> {
    let bytes = hex::decode("0707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707074869ea27fd42842bc5d1de568bd07f86555d6c04e203b81462b72c60f78613ab").unwrap();
    let file = tempfile::NamedTempFile::new().expect("temporary key file");
    std::fs::write(file.path(), bytes).expect("persist test signing key");
    Arc::new(
        olympus_tauri_lib::anchoring::checkpoint_pq::load_signing_key(file.path())
            .expect("load the persisted test key"),
    )
}
