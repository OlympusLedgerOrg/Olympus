// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `GET /monitor/checkpoint-authorities`: publish the SLH-DSA checkpoint keys
//! this node verifies format-3 checkpoints under (ADR-0048 step 4).
//!
//! # Why this exists
//!
//! `GET /monitor/proof/{content_hash}` serves a record's path and the signed
//! checkpoint covering it, which names its signer only by key ID. An auditor
//! folds the path and checks the SLH-DSA signature itself
//! (`olympus_crypto::checkpoint_v6::verify_record` or a `verifiers/` port), so
//! it needs the public key behind that ID. This endpoint serves it once, so a
//! browser can pre-fill the anchor instead of asking for 128 hex characters.
//!
//! The set is exactly what the proof endpoint's `serverReportsValid` can
//! resolve (`anchoring::checkpoint_pq::trusted_checkpoint_key`). Before an
//! ADR-0041 genesis: every pin in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`, then
//! the locally loaded checkpoint key when no pin names it. After genesis:
//! the Active trust-list snapshot's `checkpoint_authority` entries alone
//! (`"source": "trust_list"`), and none while the snapshot is stale or when
//! startup could not reconcile the accepted trust list.
//!
//! # Trust note: a key served by the audited node is a convenience
//!
//! These keys are self-reported by the node whose output is being audited. A
//! node that forged a checkpoint could serve the forging key here and the
//! check would pass. An auditor verifying evidence from an untrusted source
//! MUST obtain the checkpoint key out-of-band; a consumer MUST keep the anchor
//! overridable and mark an autofilled one (`selfReported` is always `true`).
//!
//! # Windows
//!
//! A pin may carry an inclusive `valid_from`/`valid_until` window. Before
//! genesis, this node signs, verifies and serves a checkpoint under a pin
//! only when the window covers the checkpoint's timestamp (audit A5-P2-2),
//! and the persistence challenge reads the same window (ADR-0031 §4).
//! After genesis every verification applies the trust-list window, which
//! ends before its `valid_until`; it is served as the inclusive
//! `valid_until - 1`, so `windowBounds` stays one convention on the wire.
//! The local key carries no window and is marked `"source": "local"`: it is
//! the key this node signs with, not one an operator has told third parties
//! to accept.
//!
//! # Auth and router placement
//!
//! Unauthenticated and on both listeners, including the Tor-facing
//! `public_router`: the response is a constant set of public keys with no
//! caller-chosen input, so unlike `GET /monitor/proof/blake3/absence` it is
//! not an existence oracle.

use axum::{extract::State, http::StatusCode, Json};
use serde::Serialize;

use olympus_crypto::checkpoint_pq::{checkpoint_pq_key_id, CHECKPOINT_PQ_SUITE};

use crate::anchoring::checkpoint_pq::{accepted_keys, AcceptedCheckpointKey, KeySource};
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "detail": detail })))
}

/// The wire value of [`CheckpointAuthoritiesResponse::window_bounds`]: both
/// ends of a pin window are inclusive (`PinWindow::covers`). A consumer that
/// does not recognise this string MUST NOT guess the convention.
pub const WINDOW_BOUNDS_INCLUSIVE: &str = "inclusive";

/// One checkpoint key: public material only.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointAuthorityEntry {
    /// `BLAKE3("OLY:CHECKPOINT:PQ:KEY:V1" || publicKey)`, lowercase hex: the
    /// value a checkpoint's `keyIdHex` names.
    pub key_id_hex: String,
    /// The SLH-DSA-SHA2-256s public key, 64 bytes as lowercase hex.
    pub public_key_hex: String,
    /// `"pinned"` (from `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS`), `"local"`
    /// (the key this node signs with, not pinned), or `"trust_list"` (a
    /// `checkpoint_authority` entry of the Active trust-list snapshot).
    pub source: &'static str,
    /// Earliest checkpoint time (Unix seconds, inclusive) the pin covers.
    /// `null` = no lower bound.
    pub valid_from: Option<i64>,
    /// Latest checkpoint time (Unix seconds, inclusive) the pin covers.
    /// `null` = no upper bound.
    pub valid_until: Option<i64>,
}

/// This node's checkpoint keys, ready to pin.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointAuthoritiesResponse {
    /// The signature suite every key is for.
    pub suite: &'static str,
    /// Bound convention of `validFrom` / `validUntil`: [`WINDOW_BOUNDS_INCLUSIVE`].
    pub window_bounds: &'static str,
    /// Always `true`: these keys are reported by the node being audited.
    pub self_reported: bool,
    /// Pins in key ID order, then the unpinned local key; or the trust-list
    /// entries in snapshot order. Never empty: an empty set is a `503`, not
    /// a `200`.
    pub entries: Vec<CheckpointAuthorityEntry>,
}

fn entry_of(key: &AcceptedCheckpointKey) -> CheckpointAuthorityEntry {
    CheckpointAuthorityEntry {
        key_id_hex: hex::encode(checkpoint_pq_key_id(&key.public_key)),
        public_key_hex: hex::encode(key.public_key),
        source: match key.source {
            KeySource::Pinned => "pinned",
            KeySource::Local => "local",
            KeySource::TrustList => "trust_list",
        },
        valid_from: key.window.valid_from,
        valid_until: key.window.valid_until,
    }
}

/// The `code` of the `503` a node answers when a trust list decides and
/// grants no key: lost trust, which loading or pinning a key does not fix.
pub const TRUST_LIST_GRANTS_NO_KEY: &str = "TRUST_LIST_GRANTS_NO_CHECKPOINT_KEY";

fn response_of(
    keys: &[AcceptedCheckpointKey],
    trust_list_decides: bool,
) -> Result<CheckpointAuthoritiesResponse, ApiError> {
    if keys.is_empty() {
        let (code, detail) = if trust_list_decides {
            (
                TRUST_LIST_GRANTS_NO_KEY,
                "This node's trust list is stale or grants no checkpoint key: it can verify no \
                 checkpoint. Obtain the checkpoint key out-of-band.",
            )
        } else {
            (
                "NO_CHECKPOINT_KEY",
                "No checkpoint key is pinned or loaded on this node: it can verify no \
                 checkpoint. Obtain the checkpoint key out-of-band.",
            )
        };
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "detail": detail, "code": code })),
        ));
    }
    Ok(CheckpointAuthoritiesResponse {
        suite: CHECKPOINT_PQ_SUITE,
        window_bounds: WINDOW_BOUNDS_INCLUSIVE,
        self_reported: true,
        entries: keys.iter().map(entry_of).collect(),
    })
}

/// Serve the checkpoint keys this node accepts. `503` when it has none (it
/// can verify no checkpoint, so an empty `200` would read as "no anchor
/// needed"), with a `code` that tells a missing key from a trust list that
/// grants none; `500` when the pin configuration is malformed.
pub async fn get_checkpoint_authorities(
    State(_state): State<AppState>,
) -> Result<Json<CheckpointAuthoritiesResponse>, ApiError> {
    let keys = accepted_keys().map_err(|e| {
        tracing::error!("monitor: checkpoint-authorities: {e}");
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The checkpoint key pin configuration is invalid.",
        )
    })?;
    let trust_list_decides = !matches!(crate::trust::runtime::active_unless_failed(), Ok(None));
    response_of(&keys, trust_list_decides).map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchoring::checkpoint_pq::PinWindow;

    fn key(
        byte: u8,
        source: KeySource,
        from: Option<i64>,
        until: Option<i64>,
    ) -> AcceptedCheckpointKey {
        AcceptedCheckpointKey {
            public_key: [byte; 64],
            source,
            window: PinWindow {
                valid_from: from,
                valid_until: until,
            },
        }
    }

    fn pinned(byte: u8, from: Option<i64>, until: Option<i64>) -> AcceptedCheckpointKey {
        key(byte, KeySource::Pinned, from, until)
    }

    #[test]
    fn an_empty_key_set_fails_closed() {
        for (trust_list_decides, code) in [
            (false, "NO_CHECKPOINT_KEY"),
            (true, TRUST_LIST_GRANTS_NO_KEY),
        ] {
            let (status, body) =
                response_of(&[], trust_list_decides).expect_err("no key must be a 503");
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["code"], code);
        }
    }

    /// The key ID is computed independently here from the public key, so a
    /// handler that served some other ID (or the key under the wrong label)
    /// fails; the window and source reach the wire unchanged.
    #[test]
    fn entries_carry_key_id_key_source_and_window() {
        let local = key(0x0c, KeySource::Local, None, None);
        let listed = key(0x0d, KeySource::TrustList, Some(100), Some(199));
        let body = response_of(&[pinned(0x0a, Some(5), Some(9)), local, listed], false).unwrap();
        assert_eq!(body.suite, "slh-dsa-sha2-256s");
        assert_eq!(body.window_bounds, "inclusive");
        assert!(body.self_reported);
        assert_eq!(body.entries.len(), 3);

        let pin = &body.entries[0];
        let expected_id = blake3::Hasher::new()
            .update(b"OLY:CHECKPOINT:PQ:KEY:V1")
            .update(&[0x0a; 64])
            .finalize();
        assert_eq!(pin.key_id_hex, hex::encode(expected_id.as_bytes()));
        assert_eq!(pin.public_key_hex, "0a".repeat(64));
        assert_eq!(pin.source, "pinned");
        assert_eq!((pin.valid_from, pin.valid_until), (Some(5), Some(9)));

        let local = &body.entries[1];
        assert_eq!(local.public_key_hex, "0c".repeat(64));
        assert_eq!(local.source, "local");
        assert_eq!((local.valid_from, local.valid_until), (None, None));

        let listed = &body.entries[2];
        assert_eq!(listed.public_key_hex, "0d".repeat(64));
        assert_eq!(listed.source, "trust_list");
        assert_eq!(
            (listed.valid_from, listed.valid_until),
            (Some(100), Some(199))
        );
    }

    /// The field set is public material only; a new field has to pass here.
    #[test]
    fn response_field_set_is_pinned() {
        let body = response_of(&[pinned(0x0a, None, None)], false).unwrap();
        let json = serde_json::to_value(&body).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["entries", "selfReported", "suite", "windowBounds"]);
        let mut entry_keys: Vec<&str> = json["entries"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        entry_keys.sort_unstable();
        assert_eq!(
            entry_keys,
            [
                "keyIdHex",
                "publicKeyHex",
                "source",
                "validFrom",
                "validUntil"
            ]
        );
        assert!(json["entries"][0]["validFrom"].is_null());
    }
}
