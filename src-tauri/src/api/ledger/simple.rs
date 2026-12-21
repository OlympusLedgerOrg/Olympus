//! User-friendly document ingestion and verification (`/ledger/ingest/simple`,
//! `/ledger/verify/simple`). Uses bounded streaming helpers in simple_upload.

use axum::{
    extract::{Multipart, State},
    http::StatusCode,
    Json,
};
use uuid::Uuid;

use super::*;
use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::AppState;

use super::simple_upload::{
    admit_upload, multipart_error, read_file_hash, read_lookup, read_text_field_capped,
    SimpleLookup, MAX_TEXT_FIELD_BYTES, MAX_UPLOAD_BYTES, SIMPLE_UPLOAD_SLOTS,
};

/// Strip control characters and cap length before a client-supplied
/// filename is reflected back in a response body — avoids smuggling
/// newlines / escape sequences through and bounds the echoed size.
fn sanitize_filename(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(255).collect()
}

// ── Route: POST /ledger/ingest/simple ────────────────────────────────────────

pub(super) async fn simple_document_ingest(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<SimpleIngestionResponse>), ApiError> {
    // Audit fix: `/ledger/ingest/simple` is a write path. Restrict to
    // keys that carry one of the write-side scopes; a bare `read` /
    // `verify` / `prove` key MUST NOT be able to commit documents.
    const WRITE_SCOPES: &[&str] = &["ingest", "write", "commit", "admin"];
    if !WRITE_SCOPES.iter().any(|s| auth.has_scope(s)) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "API key lacks write scope (need one of: ingest, write, commit, admin).",
        ));
    }

    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let _upload_slot = admit_upload(&SIMPLE_UPLOAD_SLOTS)?;
    let mut file: Option<(String, usize)> = None;
    let mut filename = String::from("upload");
    let mut request_id: Option<String> = None;
    let mut description: Option<String> = None;

    while let Some(mut field) = multipart.next_field().await.map_err(multipart_error)? {
        // Own the field name before borrowing `field` mutably below.
        let name = field.name().map(|s| s.to_owned());
        match name.as_deref() {
            Some("file") => {
                if let Some(n) = field.file_name().map(|s| s.to_owned()) {
                    filename = sanitize_filename(&n);
                }
                file = Some(read_file_hash(&mut field, MAX_UPLOAD_BYTES).await?);
            }
            Some("request_id") => {
                request_id = Some(
                    read_text_field_capped(&mut field, MAX_TEXT_FIELD_BYTES, "request_id").await?,
                );
            }
            Some("description") => {
                description = Some(
                    read_text_field_capped(&mut field, MAX_TEXT_FIELD_BYTES, "description").await?,
                );
            }
            _ => {}
        }
    }

    let (doc_hash, file_len) = file.ok_or_else(|| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "No file field in request.",
        )
    })?;

    let mut steps: Vec<IngestionStep> = Vec::new();

    steps.push(IngestionStep {
        step: 1,
        label: "File received".to_owned(),
        status: "ok",
        detail: format!("Received {} ({} bytes)", filename, file_len),
    });

    steps.push(IngestionStep {
        step: 2,
        label: "Fingerprint computed".to_owned(),
        status: "ok",
        detail: format!("BLAKE3: {doc_hash}"),
    });

    // Atomically insert or return the existing row — eliminates the TOCTOU race
    // that a SELECT-then-INSERT would have under concurrent ingestion of the same
    // document fingerprint.
    let commit_row_id = Uuid::new_v4().to_string();
    let commit_id = format!("0x{}", hex::encode(Uuid::new_v4().as_bytes()));
    let now = naive_utc();

    // Wrap doc_commits insert + ledger_activities insert in a single
    // transaction so an audit-log failure does not leave the commit row
    // orphaned without a matching activity entry. Audit L-API-5.
    let mut tx = pool.begin().await.map_err(db_err)?;

    let inserted_row = sqlx::query_as::<_, DocCommitRow>(
        r#"INSERT INTO doc_commits
               (id, request_id, doc_hash, commit_id, epoch_timestamp, shard_id,
                merkle_root, zk_proof, is_multi_recipient)
           VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL, FALSE)
           ON CONFLICT (doc_hash)
               DO NOTHING
           RETURNING id, request_id, doc_hash, commit_id, epoch_timestamp, shard_id,
                     merkle_root, zk_proof"#,
    )
    .bind(&commit_row_id)
    .bind(request_id.as_deref())
    .bind(&doc_hash)
    .bind(&commit_id)
    .bind(now)
    .bind(DEFAULT_SHARD)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;

    // `INSERT .. ON CONFLICT DO NOTHING` may wait for a concurrent insert of
    // the same fingerprint. Under READ COMMITTED the following statement gets
    // a fresh snapshot and can safely load that now-committed row without ever
    // acquiring UPDATE privilege over this write-once evidence table.
    let (upsert_row, is_duplicate) = match inserted_row {
        Some(row) => (row, false),
        None => {
            let row = sqlx::query_as::<_, DocCommitRow>(
                r#"SELECT id, request_id, doc_hash, commit_id, epoch_timestamp, shard_id,
                          merkle_root, zk_proof
                   FROM doc_commits
                   WHERE doc_hash = $1"#,
            )
            .bind(&doc_hash)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            (row, true)
        }
    };

    if is_duplicate {
        // Nothing to write — release the transaction (no rows mutated).
        tx.rollback().await.map_err(db_err)?;
        steps.push(IngestionStep {
            step: 3,
            label: "Duplicate detected".to_owned(),
            status: "ok",
            detail: format!("Already recorded as commit {}", upsert_row.commit_id),
        });
        return Ok((
            StatusCode::OK,
            Json(SimpleIngestionResponse {
                status: "exists",
                anchored: false,
                commit_id: upsert_row.commit_id,
                doc_hash: upsert_row.doc_hash,
                shard_id: upsert_row.shard_id,
                epoch: crate::time_compat::secs(upsert_row.epoch_timestamp),
                message: "Document already recorded (UNANCHORED — no checkpoint covers simple-ledger commits; this is not a verified ledger record).".to_owned(),
                steps,
            }),
        ));
    }

    steps.push(IngestionStep {
        step: 3,
        label: "Recorded (unanchored)".to_owned(),
        status: "ok",
        detail: format!("Commit ID: {}", upsert_row.commit_id),
    });

    // Insert ledger_activity.
    let activity_id = Uuid::new_v4().to_string();
    let desc = description.as_deref().unwrap_or(&filename);
    sqlx::query(
        "INSERT INTO ledger_activities
             (id, timestamp, activity_type, title, description, related_commit_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&activity_id)
    .bind(crate::time_compat::now_utc())
    .bind("DOCUMENT_SUBMITTED")
    .bind("Document Recorded")
    .bind(format!(
        "Document '{desc}' recorded with fingerprint {doc_hash}"
    ))
    .bind(&upsert_row.commit_id)
    .bind(request_id.as_deref())
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::warn!("failed to insert ledger_activity: {e}");
        db_err(e)
    })?;

    tx.commit().await.map_err(db_err)?;

    steps.push(IngestionStep {
        step: 4,
        label: "Activity logged".to_owned(),
        status: "ok",
        detail: "Ledger activity recorded.".to_owned(),
    });

    Ok((
        StatusCode::CREATED,
        Json(SimpleIngestionResponse {
            status: "success",
            anchored: false,
            commit_id: upsert_row.commit_id,
            doc_hash: upsert_row.doc_hash,
            shard_id: DEFAULT_SHARD.to_owned(),
            epoch: crate::time_compat::secs(now),
            message: "Document recorded (UNANCHORED — no checkpoint covers simple-ledger commits; this is not a verified ledger record).".to_owned(),
            steps,
        }),
    ))
}

// ── Route: POST /ledger/verify/simple ────────────────────────────────────────

pub(super) async fn simple_document_verify(
    State(state): State<AppState>,
    _rl: RateLimit,
    multipart: Multipart,
) -> Result<Json<SimpleVerificationResponse>, ApiError> {
    simple_document_verify_with_slots(state, multipart, &SIMPLE_UPLOAD_SLOTS).await
}

async fn simple_document_verify_with_slots(
    state: AppState,
    mut multipart: Multipart,
    slots: &tokio::sync::Semaphore,
) -> Result<Json<SimpleVerificationResponse>, ApiError> {
    // Preserve the loopback fail-fast behavior when the database is down.
    if state.pool.is_none() {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Database unavailable.",
        ));
    }
    let _upload_slot = admit_upload(slots)?;
    let lookup = read_lookup(&mut multipart, true).await?;
    verify_lookup(&state, lookup).await
}

/// Onion callers must compute file fingerprints locally. Retain the legacy
/// identifier lookups, but never hash raw file parts on this surface.
#[cfg(feature = "federation")]
pub(super) async fn simple_document_verify_public(
    State(state): State<AppState>,
    _rl: RateLimit,
    mut multipart: Multipart,
) -> Result<Json<SimpleVerificationResponse>, ApiError> {
    let lookup = read_lookup(&mut multipart, false).await?;
    verify_lookup(&state, lookup).await
}

async fn verify_lookup(
    state: &AppState,
    lookup: SimpleLookup,
) -> Result<Json<SimpleVerificationResponse>, ApiError> {
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    let row: Option<DocCommitRow> = match lookup {
        SimpleLookup::CommitId(cid) => sqlx::query_as::<_, DocCommitRow>(
            "SELECT id, request_id, doc_hash, commit_id, epoch_timestamp, shard_id,
                    merkle_root, zk_proof
             FROM doc_commits WHERE commit_id = $1 LIMIT 1",
        )
        .bind(cid)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?,
        SimpleLookup::DocHash(hash) => sqlx::query_as::<_, DocCommitRow>(
            "SELECT id, request_id, doc_hash, commit_id, epoch_timestamp, shard_id,
                    merkle_root, zk_proof
             FROM doc_commits WHERE doc_hash = $1 LIMIT 1",
        )
        .bind(hash)
        .fetch_optional(pool)
        .await
        .map_err(db_err)?,
    };

    Ok(Json(simple_verification_response(row)))
}

/// Build the simple-verify verdict for a looked-up row.
///
/// Audit Slice 6 H1: a `doc_commits` row is never checkpointed, so its
/// presence — honest or planted — proves nothing anchored. The verdict is
/// therefore never verified: a present row is `unanchored`, an absent one
/// `not_found`, whatever `merkle_root` the row claims. Anchored
/// verification is the checkpointed ingest + monitor-proof path.
fn simple_verification_response(row: Option<DocCommitRow>) -> SimpleVerificationResponse {
    match row {
        Some(r) => SimpleVerificationResponse {
            verified: false,
            anchored: false,
            verdict: "unanchored",
            commit_id: Some(r.commit_id),
            doc_hash: Some(r.doc_hash),
            epoch: Some(crate::time_compat::secs(r.epoch_timestamp)),
            shard_id: Some(r.shard_id),
            merkle_root: r.merkle_root,
            message: "UNANCHORED — a simple-ledger row exists for this document, but no checkpoint covers simple-ledger commits, so this is not a verified ledger record."
                .to_owned(),
        },
        None => SimpleVerificationResponse {
            verified: false,
            anchored: false,
            verdict: "not_found",
            commit_id: None,
            doc_hash: None,
            epoch: None,
            shard_id: None,
            merkle_root: None,
            message: "Document not found in the simple ledger.".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn planted_row(merkle_root: Option<String>) -> DocCommitRow {
        DocCommitRow {
            id: "row".to_owned(),
            request_id: None,
            doc_hash: "77".repeat(32),
            commit_id: "0xdeadbeef".to_owned(),
            epoch_timestamp: time::macros::datetime!(2020-01-01 0:00),
            shard_id: "forged-shard".to_owned(),
            merkle_root,
            zk_proof: None,
        }
    }

    #[test]
    fn planted_simple_row_is_unanchored_never_verified() {
        // Slice 6 H1 PoC: a planted row (never-submitted document, backdated
        // epoch, forged shard) previously returned verified:true. Even a row
        // claiming a merkle_root is a DB assertion, not a checkpoint proof.
        for root in [None, Some("ab".repeat(32))] {
            let resp = simple_verification_response(Some(planted_row(root)));
            assert!(!resp.verified);
            assert!(!resp.anchored);
            assert_eq!(resp.verdict, "unanchored");
            assert!(resp.message.starts_with("UNANCHORED"), "{}", resp.message);
        }
        let resp = simple_verification_response(None);
        assert!(!resp.verified);
        assert!(!resp.anchored);
        assert_eq!(resp.verdict, "not_found");
    }

    #[tokio::test]
    async fn busy_local_verify_never_polls_multipart_body() {
        use axum::{
            body::{Body, Bytes},
            extract::FromRequest,
            http::{header::CONTENT_TYPE, Request},
        };
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let slots = tokio::sync::Semaphore::new(1);
        let _occupied = slots.try_acquire().unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let body_polls = Arc::clone(&polls);
        let stream = futures_util::stream::once(async move {
            body_polls.fetch_add(1, Ordering::Relaxed);
            Ok::<_, std::convert::Infallible>(Bytes::from_static(b"unused"))
        });
        let multipart = Multipart::from_request(
            Request::post("/ledger/verify/simple")
                .header(CONTENT_TYPE, "multipart/form-data; boundary=bound")
                .body(Body::from_stream(stream))
                .unwrap(),
            &(),
        )
        .await
        .unwrap();
        // A lazy pool has no network connection. Busy admission must fail
        // before reading the supplied body or issuing any database query.
        let state = AppState::new(Some(
            sqlx::PgPool::connect_lazy("postgres://invalid/db").unwrap(),
        ));
        let (status, Json(body)) =
            match simple_document_verify_with_slots(state, multipart, &slots).await {
                Err(error) => error,
                Ok(_) => panic!("busy legacy verify must be refused"),
            };
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body["detail"],
            "Simple ledger upload capacity is full; retry shortly."
        );
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn sanitize_filename_strips_control_and_caps_length() {
        // Control chars (newlines/tabs/CR) removed so a client filename can't
        // smuggle escape sequences into a reflected response body.
        assert_eq!(sanitize_filename("a\nb\tc\r"), "abc");
        // Ordinary names pass through unchanged.
        assert_eq!(sanitize_filename("report.pdf"), "report.pdf");
        // Length capped at 255.
        assert_eq!(sanitize_filename(&"x".repeat(300)).len(), 255);
    }
}
