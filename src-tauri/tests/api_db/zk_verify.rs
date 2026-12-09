//! HTTP integration coverage for `POST /zk/verify` (`src-tauri/src/api/zk/mod.rs`).
//!
//! The route's one live identifier is `canonicalization_receipt_inclusion`
//! (ADR-0045 step 5): a RISC Zero receipt plus a BLAKE3 SMT membership proof
//! under a signed shard root. These tests pin the guards that fire before a
//! real receipt is needed:
//!
//! * auth gating (401 without a key)
//! * unknown circuit (400)
//! * `410 Gone` for every retired Groth16 identifier, whatever the body
//! * each part of the composite is required (400)
//! * the receipt is checked first: a malformed one is refused before the
//!   membership evidence or the database is consulted
//!
//! The membership and attestation checks have unit tests in the module.

use crate::common;

use serde_json::{json, Value};

const LIVE: &str = "canonicalization_receipt_inclusion";

/// A body with every part present. The evidence parses but is not checked
/// here: a receipt never verifies in these tests.
fn live_body() -> Value {
    let zero = [0u8; 32];
    json!({
        "circuit": LIVE,
        "canonicalizationReceipt": "AAAA",
        "sourceCommitment": "00".repeat(32),
        "smtEvidence": {
            "shardId": "files",
            "proof": { "key": zero, "siblings": [], "root_hash": zero },
            "blake3SmtRoot": "00".repeat(32),
        },
    })
}

async fn post(h: &common::TestHarness, body: &Value) -> (u16, Value) {
    let resp =
        common::post_json_with_key(&h.client, &common::url(h, "/zk/verify"), &h.api_key, body)
            .await;
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or_default())
}

#[tokio::test]
async fn verify_without_auth_is_401() {
    let h = common::boot().await;
    let resp =
        common::post_json_no_auth(&h.client, &common::url(h, "/zk/verify"), &live_body()).await;
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn verify_rejects_unknown_circuit() {
    let h = common::boot().await;
    let mut body = live_body();
    body["circuit"] = json!("totally_made_up_circuit");
    let (status, body) = post(h, &body).await;
    assert_eq!(status, 400);
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown circuit"),
        "expected 'unknown circuit' error, got {body}"
    );
}

#[tokio::test]
async fn verify_retires_every_groth16_identifier() {
    let h = common::boot().await;
    for id in [
        "document_existence",
        "non_existence",
        "unified_canonicalization_inclusion_root_sign",
        "unified_canonicalization_inclusion_root",
        "unified_section_commitment_inclusion_root",
    ] {
        // The old Groth16 body shape, including an H-2-tripping treeSize=0:
        // the identifier is refused before any of it is read.
        let (status, body) = post(
            h,
            &json!({
                "circuit": id,
                "proofJson": "{}",
                "publicSignals": ["7", "1", "2", "0", "0"],
            }),
        )
        .await;
        assert_eq!(status, 410, "{id}: {body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("retired"),
            "{id}: expected a retirement notice, got {body}"
        );
    }
}

#[tokio::test]
async fn verify_requires_each_part_of_the_composite() {
    let h = common::boot().await;
    for field in ["canonicalizationReceipt", "sourceCommitment", "smtEvidence"] {
        let mut body = live_body();
        body.as_object_mut().expect("object").remove(field);
        let (status, body) = post(h, &body).await;
        assert_eq!(status, 400, "{field}: {body}");
        assert!(
            body["error"].as_str().unwrap_or_default().contains(field),
            "{field}: {body}"
        );
    }
}

#[tokio::test]
async fn verify_checks_the_receipt_before_the_membership_evidence() {
    let h = common::boot().await;
    // "AAAA" is canonical base64 for three zero bytes, which is not a receipt.
    // The evidence beside it is a non-existence proof under an unattested root,
    // so a 200 `valid: false` here would mean membership ran first.
    let (status, body) = post(h, &live_body()).await;
    assert!(
        status == 400 || status == 503,
        "a malformed receipt must be refused, got {status}: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .starts_with("canonicalization receipt"),
        "{body}"
    );
}
