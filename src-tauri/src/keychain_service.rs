// SPDX-License-Identifier: Apache-2.0

//! OS-keychain service naming shared by the IPC commands and bootstrap.
//!
//! The service name includes the Tauri app identifier, so a test build with an
//! overridden identifier (for example `io.olympus.ledger.tjcheck`) gets its own
//! keychain namespace and cannot read, overwrite or delete the real app's
//! entries.

pub(crate) const BJJ_KEYCHAIN_ACCOUNT: &str = "bjj_authority_key";

/// Keychain service for one app identifier.
pub(crate) fn service_for_identifier(identifier: &str) -> String {
    format!("olympus-desktop:{identifier}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_is_scoped_to_the_app_identifier() {
        let real = service_for_identifier("io.olympus.ledger");
        let test = service_for_identifier("io.olympus.ledger.tjcheck");
        assert_eq!(real, "olympus-desktop:io.olympus.ledger");
        assert_ne!(real, test);
        assert!(test.ends_with(":io.olympus.ledger.tjcheck"));
    }
}
