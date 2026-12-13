// SPDX-License-Identifier: Apache-2.0

// ─── OS keychain ──────────────────────────────────────────────────────────────
// Thin wrappers over the `keyring` crate (Windows Credential Manager, macOS
// Keychain, Linux libsecret). The service is fixed for this build's app
// identifier and the account is fixed in native code: the renderer must never
// choose either one.

use tauri::Manager;

use crate::keychain_service::service_for_identifier;

const API_KEYCHAIN_ACCOUNT: &str = "api_key";
const API_KEY_HEX_LEN: usize = 64;
const KEYCHAIN_UNAVAILABLE: &str = "the OS keychain is unavailable";

fn validate_keychain_api_key(value: &str) -> Result<(), String> {
    if value.len() == API_KEY_HEX_LEN && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err("API key must be exactly 64 hexadecimal characters".to_owned())
    }
}

fn api_keychain_entry(service: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(service, API_KEYCHAIN_ACCOUNT).map_err(|_| KEYCHAIN_UNAVAILABLE.to_owned())
}

fn read_keychain_api_key(service: &str) -> Result<Option<String>, String> {
    let entry = api_keychain_entry(service)?;
    match entry.get_password() {
        Ok(value) => {
            validate_keychain_api_key(&value)?;
            Ok(Some(value))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(KEYCHAIN_UNAVAILABLE.to_owned()),
    }
}

fn write_keychain_api_key(service: &str, value: &str) -> Result<(), String> {
    validate_keychain_api_key(value)?;
    api_keychain_entry(service)?
        .set_password(value)
        .map_err(|_| KEYCHAIN_UNAVAILABLE.to_owned())
}

fn delete_keychain_api_key(service: &str) -> Result<(), String> {
    match api_keychain_entry(service)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => Err(KEYCHAIN_UNAVAILABLE.to_owned()),
    }
}

/// Read the API key for this build's app identifier. Returns `None` if no
/// entry exists (not an error — callers use it for "first launch" detection).
#[tauri::command]
pub(crate) fn keychain_get(app: tauri::AppHandle) -> Result<Option<String>, String> {
    read_keychain_api_key(&service_for_identifier(&app.config().identifier))
}

/// Write a validated API key to this build's app-identifier service.
#[tauri::command]
pub(crate) fn keychain_set(app: tauri::AppHandle, value: String) -> Result<(), String> {
    write_keychain_api_key(&service_for_identifier(&app.config().identifier), &value)
}

/// Delete this build's API-key account. Idempotent if it does not exist.
#[tauri::command]
pub(crate) fn keychain_delete(app: tauri::AppHandle) -> Result<(), String> {
    delete_keychain_api_key(&service_for_identifier(&app.config().identifier))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renderer_keychain_account_is_fixed_and_separate_from_authority_material() {
        assert_eq!(API_KEYCHAIN_ACCOUNT, "api_key");
        assert_ne!(
            API_KEYCHAIN_ACCOUNT,
            crate::keychain_service::BJJ_KEYCHAIN_ACCOUNT
        );
    }

    #[test]
    fn keychain_api_key_validation_is_exact_and_bounded() {
        assert!(validate_keychain_api_key(&"ab".repeat(32)).is_ok());
        assert!(validate_keychain_api_key(&"AB".repeat(32)).is_ok());
        assert!(validate_keychain_api_key(&"a".repeat(63)).is_err());
        assert!(validate_keychain_api_key(&"a".repeat(65)).is_err());
        assert!(validate_keychain_api_key(&"g".repeat(64)).is_err());
        assert!(validate_keychain_api_key(&"a".repeat(1_000_000)).is_err());
    }
}
