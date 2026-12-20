// SPDX-License-Identifier: Apache-2.0

//! Desktop first-operator setup IPC.
//!
//! The first person to install Olympus needs a usable write/admin account,
//! but public HTTP registration must never establish administrative
//! authority and loopback confers none (GODMODE spec V2.1 §7.6). This
//! command is the contained desktop path: it exists only in the Tauri
//! binary (headless `olympus-server` has no IPC surface), it requires a
//! native confirmation dialog answered by the OS user at the machine, and
//! the account creation itself refuses permanently once any non-`system`
//! user exists (`api::user_auth::create_first_operator`).
//!
//! Residual, stated plainly: any JavaScript running in the main webview can
//! *invoke* this command (custom Tauri commands are not ACL-gated). The
//! native dialog is what binds creation to a human at the machine — a
//! script can raise the prompt but cannot answer it — and the one-shot
//! closure bounds the window to before the first account exists. The full
//! Stage 0 ceremony (CLI + challenge + PQ proof of possession) supersedes
//! this when it lands; nothing here weakens that path.

use super::server_state::PoolState;

/// Response mirrored to the webview: same shape as `POST /auth/register`.
#[derive(serde::Serialize)]
pub(crate) struct FirstOperatorResponse {
    user_id: String,
    email: String,
    api_key: String,
    key_id: String,
    scopes: Vec<String>,
    role: &'static str,
    checkpoint_key_id: String,
    checkpoint_production_enabled: bool,
}

#[cfg(target_os = "linux")]
fn native_dialog_helper_error() -> Option<String> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = std::env::split_paths(&path).any(|dir| {
        ["zenity", "kdialog"].iter().any(|name| {
            let candidate = dir.join(name);
            candidate.is_file()
        })
    });
    (!found).then(|| {
        "first-operator setup cannot open its native confirmation dialog: neither zenity          nor kdialog is installed. Install zenity (or kdialog), then retry; setup was not          cancelled by you and no account or keys were created"
            .to_owned()
    })
}

#[cfg(not(target_os = "linux"))]
fn native_dialog_helper_error() -> Option<String> {
    None
}

/// True when the effective locale names a UTF-8 encoding. Precedence
/// follows POSIX: `LC_ALL` wins over `LC_CTYPE`, which wins over `LANG`;
/// the first non-empty value decides, and none set means the POSIX/C
/// locale, which is not UTF-8.
fn locale_is_utf8(lc_all: Option<&str>, lc_ctype: Option<&str>, lang: Option<&str>) -> bool {
    let effective = [lc_all, lc_ctype, lang]
        .into_iter()
        .flatten()
        .find(|value| !value.is_empty());
    effective.is_some_and(|value| {
        let lower = value.to_ascii_lowercase();
        lower.contains("utf-8") || lower.contains("utf8")
    })
}

/// On Linux the native dialog is zenity/kdialog, which exits non-zero
/// when an argument is not encodable in the locale charset (QA7: the
/// em-dash title under the POSIX locale). The dialog plugin reports
/// that failure through the same `false` as a user pressing Cancel, so
/// the only honest distinction is a preflight: the title and buttons
/// are ASCII-only, leaving a non-ASCII account email as the one
/// argument that can still trip the helper. Refuse by name instead of
/// letting the UI claim setup was cancelled.
#[cfg(target_os = "linux")]
fn native_dialog_locale_error(email: &str) -> Option<String> {
    if email.is_ascii() {
        return None;
    }
    let lc_all = std::env::var("LC_ALL").ok();
    let lc_ctype = std::env::var("LC_CTYPE").ok();
    let lang = std::env::var("LANG").ok();
    (!locale_is_utf8(lc_all.as_deref(), lc_ctype.as_deref(), lang.as_deref())).then(|| {
        "first-operator setup cannot open its native confirmation dialog: the account email \
         contains non-ASCII characters and the system locale is not UTF-8, so zenity/kdialog \
         would fail before showing it. Set a UTF-8 locale (for example LANG=C.UTF-8), then \
         retry; setup was not cancelled by you and no account or keys were created"
            .to_owned()
    })
}

#[cfg(not(target_os = "linux"))]
fn native_dialog_locale_error(_email: &str) -> Option<String> {
    None
}

#[tauri::command]
pub(crate) async fn create_first_operator(
    app: tauri::AppHandle,
    pool_state: tauri::State<'_, PoolState>,
    email: String,
    password: String,
    name: String,
) -> Result<FirstOperatorResponse, String> {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

    if let Some(error) = native_dialog_helper_error() {
        return Err(error);
    }
    if let Some(error) = native_dialog_locale_error(&email) {
        return Err(error);
    }
    let pool = pool_state
        .pool()
        .ok_or_else(|| "the local Olympus server has not finished starting yet".to_owned())?;

    // Native confirmation from Rust, naming the exact account being made
    // administrator. Button-only dialog: no text entry, so the webview
    // cannot pre-answer it; cancelling creates nothing.
    let (tx, rx) = tokio::sync::oneshot::channel::<bool>();
    app.dialog()
        .message(format!(
            "Create the first operator account for {email} with full \
             administrative access to this Olympus node?\n\n\
             This also provisions this node's checkpoint PQ signing key \
             if it does not already exist. An existing key is never \
             overwritten.\n\n\
             This is a one-time setup: once any account exists, this path \
             closes permanently."
        ))
        .title("Olympus - first operator setup")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Create operator".to_owned(),
            "Cancel".to_owned(),
        ))
        .show(move |confirmed| {
            let _ = tx.send(confirmed);
        });
    if !rx.await.unwrap_or(false) {
        return Err("first-operator setup cancelled".to_owned());
    }

    // Provision keys before the account: if provisioning fails, setup stays
    // open and no read-only/admin account strands the node without
    // checkpoint production. Existing valid keys are reused verbatim.
    let app_data_dir = {
        use tauri::Manager as _;
        app.path()
            .app_data_dir()
            .map_err(|e| format!("resolve desktop app-data directory: {e}"))?
    };
    let checkpoint_key_id = tokio::task::spawn_blocking(move || {
        crate::anchoring::provisioning::provision_desktop_keys(&app_data_dir)
    })
    .await
    .map_err(|e| format!("first-operator key provisioning task failed: {e}"))??;

    let created = crate::api::user_auth::create_first_operator(&pool, &email, &password, &name)
        .await
        .map_err(|(_status, body)| {
            body.0
                .get("detail")
                .and_then(|d| d.as_str())
                .unwrap_or("first-operator setup failed")
                .to_owned()
        })?;
    Ok(FirstOperatorResponse {
        user_id: created.user_id.to_string(),
        email: created.email,
        api_key: created.api_key,
        key_id: created.key_id.to_string(),
        scopes: created.scopes,
        role: "admin",
        checkpoint_key_id,
        checkpoint_production_enabled: true,
    })
}

#[cfg(test)]
mod tests {
    use super::locale_is_utf8;

    #[test]
    fn posix_locale_is_not_utf8() {
        assert!(!locale_is_utf8(None, None, None));
        assert!(!locale_is_utf8(Some(""), Some(""), Some("")));
        assert!(!locale_is_utf8(None, None, Some("C")));
        assert!(!locale_is_utf8(None, None, Some("POSIX")));
        assert!(!locale_is_utf8(None, None, Some("en_US")));
    }

    #[test]
    fn utf8_locale_spellings_are_recognised() {
        assert!(locale_is_utf8(None, None, Some("C.UTF-8")));
        assert!(locale_is_utf8(None, None, Some("en_US.utf8")));
        assert!(locale_is_utf8(None, Some("en_GB.UTF-8"), Some("C")));
    }

    #[test]
    fn lc_all_wins_over_lang() {
        // A non-UTF-8 LC_ALL overrides a UTF-8 LANG: the helper would
        // still fail, so the preflight must not be fooled by LANG.
        assert!(!locale_is_utf8(Some("C"), None, Some("C.UTF-8")));
        assert!(locale_is_utf8(Some("C.UTF-8"), None, Some("C")));
    }
}
