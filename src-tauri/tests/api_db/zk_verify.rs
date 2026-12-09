//! HTTP integration coverage for `POST /zk/verify` (`src-tauri/src/api/zk.rs`).
//!
//! Complements the `zk_prove_*` suite (which exercises real proving +
//! verification with resolved artifacts). These tests pin the **pre-vkey
//! guards** that fire before any verifier is constructed, so they need
//! neither a resolved `proofs_dir` nor a valid proof:
//!
//! * auth gating (401 without a key)
//! * public-signal parse errors (400)
//! * unknown circuit (400)
//! * the audit **H-2** `treeSize == 0` invariant for the unified circuit — an
//!   inclusion proof with `treeSize == 0` against a non-empty root must be
//!   rejected (400) regardless of whether the pairing would otherwise check out
//! * `410 Gone` for the retired identifiers, including `document_existence`
//!   (ADR-0045 step 4)
//!
//! Request shape is camelCase: `circuit`, `proofJson` (a JSON *string*),
//! `publicSignals` (decimal-string field elements).

use crate::common;

use serde_json::{json, Value};

#[tokio::test]
async fn verify_without_auth_is_401() {
    let h = common::boot().await;
    let resp = common::post_json_no_auth(
        &h.client,
        &common::url(h, "/zk/verify"),
        &json!({
            "circuit": "unified_section_commitment_inclusion_root",
            "proofJson": "{}",
            "publicSignals": ["7", "1", "2", "1", "0"],
        }),
    )
    .await;
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn verify_rejects_malformed_signals() {
    let h = common::boot().await;
    // `parse_signals_slice` fails on a non-numeric signal — 400, before
    // any circuit match or verifier init.
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/zk/verify"),
        &h.api_key,
        &json!({
            "circuit": "unified_section_commitment_inclusion_root",
            "proofJson": "{}",
            "publicSignals": ["not_a_number", "1", "2", "1", "0"],
        }),
    )
    .await;
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn verify_rejects_unknown_circuit() {
    let h = common::boot().await;
    // Signals parse fine; the circuit name has no match arm → 400.
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/zk/verify"),
        &h.api_key,
        &json!({
            "circuit": "totally_made_up_circuit",
            "proofJson": "{}",
            "publicSignals": ["1", "2", "3"],
        }),
    )
    .await;
    assert_eq!(resp.status(), 400);
    let body: Value = resp.json().await.expect("JSON");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown circuit"),
        "expected 'unknown circuit' error, got {body}"
    );
}

#[tokio::test]
async fn verify_retires_document_existence() {
    let h = common::boot().await;
    // ["1","0","0"] used to trip H-2 with a 400. The retired identifier must
    // answer 410 before the arity check, H-2 or any verifier runs.
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/zk/verify"),
        &h.api_key,
        &json!({
            "circuit": "document_existence",
            "proofJson": "{}",
            "publicSignals": ["1", "0", "0"],
        }),
    )
    .await;
    assert_eq!(resp.status(), 410);
    let body: Value = resp.json().await.expect("JSON");
    let detail = body["error"].as_str().unwrap_or_default();
    assert!(
        detail.contains("document_existence is retired")
            && detail.contains("/monitor/proof/{content_hash}"),
        "expected the retirement notice with the path-evidence route, got {body}"
    );
}

#[tokio::test]
async fn verify_enforces_h2_empty_tree_invariant_unified() {
    let h = common::boot().await;
    // unified signal order: [canonicalHash, merkleRoot, ledgerRoot, treeSize, ledgerKeyHash].
    // The bounds check is gated on merkleRoot (idx 1) + treeSize (idx 3).
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/zk/verify"),
        &h.api_key,
        &json!({
            "circuit": "unified_section_commitment_inclusion_root",
            "proofJson": "{}",
            "publicSignals": ["7", "1", "2", "0", "0"], // merkleRoot=1 (non-empty), treeSize=0
        }),
    )
    .await;
    assert_eq!(resp.status(), 400);
    let body: Value = resp.json().await.expect("JSON");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("treeSize=0"),
        "expected H-2 treeSize=0 rejection, got {body}"
    );
}

#[tokio::test]
async fn verify_retires_false_unified_sign_identifier() {
    let h = common::boot().await;
    let resp = common::post_json_with_key(
        &h.client,
        &common::url(h, "/zk/verify"),
        &h.api_key,
        &json!({
            "circuit": "unified_canonicalization_inclusion_root_sign",
            "proofJson": "{}",
            "publicSignals": ["7", "1", "2", "1", "0"],
        }),
    )
    .await;
    assert_eq!(resp.status(), 410);
    let body: Value = resp.json().await.expect("JSON");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("is retired"),
        "expected retired-identifier rejection, got {body}"
    );
}
