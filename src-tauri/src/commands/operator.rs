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
             This is a one-time setup: once any account exists, this path \
             closes permanently."
        ))
        .title("Olympus — first operator setup")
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
    })
}
