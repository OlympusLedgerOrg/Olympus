// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `POST /federation/smt-reconcile` — the operator step ADR-0031 §4 requires
//! for rows written before migration `0038`.
//!
//! `POST /ingest/files` sets `ingest_records.smt_committed = TRUE` only when its
//! parser-SMT write succeeded; a transient failure leaves the row as a backfill
//! target, and a row committed before 0038 never had the chance to set it. The
//! reconciliation walks those rows and flips the flag **only** where the row's
//! own leaf exists in the shard subtree — the same rule the challenge route
//! applies before it may say `proven` — so a row whose leaf is missing keeps
//! `FALSE` (it is a real inconsistency, not something to paper over).
//!
//! It writes that one column and nothing else: never the tree, never the
//! receipt, never another row's flag. The `UPDATE` is guarded on the old value,
//! which makes a re-run after a crash or a concurrent pass a no-op, and keyset
//! pagination caps the walk per request and returns the `(ts, proof_id)` cursor
//! with `more`, so a large pre-0038 backlog continues from where it stopped
//! instead of re-scanning a stuck prefix or running past the request timeout.

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{Query, Request, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::api::admin_routes::FEDERATION_SMT_RECONCILE_V2;
use crate::api::ingest::sanitize_shard;
use crate::api::middleware::auth::AuthenticatedKey;
use crate::smt::{PersistentSmt, PgBackend};
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, detail: &str) -> ApiError {
    (status, Json(serde_json::json!({ "error": detail })))
}

/// Rows proved per batch. A larger pass keeps the request bounded while still
/// clearing a backlog in a few re-runs.
const RECONCILE_BATCH: i64 = 500;

/// Batches one request may walk. The cap keeps a large backlog from running
/// past the client's timeout; when it stops a still-full walk the report says
/// `more: true` so the caller can run the route again from the keyset cursor.
const RECONCILE_MAX_BATCHES: usize = 8;

#[derive(Debug, sqlx::FromRow)]
struct ReconcileRow {
    proof_id: String,
    shard_id: String,
    record_type: String,
    record_id: String,
    version: i32,
    content_hash: String,
    ts: i64,
}

/// Outcome of one operator-invoked reconciliation pass. Counts are per row:
/// `marked` means the flag was flipped in this run, `skipped` means the row was
/// left alone (no leaf, a different leaf, or another run marked it first), and
/// `failed` is an SMT or DB error the walk could not attribute. `more` is true
/// when the per-request batch budget stopped the walk; `next_after` then names
/// the last scanned row so the next call resumes past it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconciliationReport {
    pub scanned: u64,
    pub marked: u64,
    pub skipped: u64,
    pub failed: u64,
    pub more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_after: Option<ReconcileCursor>,
}

/// Keyset position of the last row a capped walk scanned. Pass `ts` and
/// `proof_id` back as `after_ts` / `after_proof_id` to resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileCursor {
    pub ts: i64,
    pub proof_id: String,
}

/// The decision a reconciliation row makes, given the leaf it proved (if any)
/// and the `content_hash` the row claims. Separated from the walk so the
/// "never claim a different record is committed" rule is unit-testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileDecision {
    Mark,
    KeepPending,
}

pub fn reconcile_decision(
    proved_value: Option<[u8; 32]>,
    row_value: [u8; 32],
) -> ReconcileDecision {
    match proved_value {
        Some(value) if value == row_value => ReconcileDecision::Mark,
        _ => ReconcileDecision::KeepPending,
    }
}

/// What one batch says about the rest of the walk, split out so the `more`
/// contract is testable without a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchOutcome {
    Done,
    Continue,
    More,
}

fn batch_outcome(batch_len: usize, batches_done: usize) -> BatchOutcome {
    if batch_len < RECONCILE_BATCH as usize {
        BatchOutcome::Done
    } else if batches_done >= RECONCILE_MAX_BATCHES {
        BatchOutcome::More
    } else {
        BatchOutcome::Continue
    }
}

/// Validate the both-or-neither resume pair.
fn parse_cursor(
    after_ts: Option<i64>,
    after_proof_id: Option<String>,
) -> Result<Option<(i64, String)>, &'static str> {
    match (after_ts, after_proof_id) {
        (None, None) => Ok(None),
        (Some(ts), Some(proof_id)) => Ok(Some((ts, proof_id))),
        _ => Err("after_ts and after_proof_id must be supplied together."),
    }
}

fn next_cursor(outcome: BatchOutcome, after: &Option<(i64, String)>) -> Option<ReconcileCursor> {
    match outcome {
        BatchOutcome::More => after.as_ref().map(|(ts, proof_id)| ReconcileCursor {
            ts: *ts,
            proof_id: proof_id.clone(),
        }),
        BatchOutcome::Done | BatchOutcome::Continue => None,
    }
}

/// Walk `smt_committed = FALSE` (optionally one shard) and flip the flag where
/// the row's own leaf proves. Writes only `ingest_records.smt_committed`, never
/// the tree, and is idempotent: the `UPDATE` is guarded on the old value, so a
/// concurrent second run marks nothing.
pub async fn reconcile_smt_committed(
    pool: &PgPool,
    shard_id: Option<&str>,
    resume_after: Option<(i64, String)>,
) -> Result<ReconciliationReport, String> {
    let tree = PersistentSmt::open_deferred(PgBackend::new(pool.clone()));
    let mut report = ReconciliationReport::default();
    let mut after = resume_after;
    let mut batches_done = 0usize;

    loop {
        let rows: Vec<ReconcileRow> = sqlx::query_as(
            "SELECT proof_id, shard_id, record_type, record_id, version, content_hash, ts
             FROM ingest_records
             WHERE smt_committed = FALSE
               AND ($1::text IS NULL OR shard_id = $1)
               AND ($2::bigint IS NULL OR (ts, proof_id) > ($2, $3))
             ORDER BY ts ASC, proof_id ASC
             LIMIT $4",
        )
        .bind(shard_id)
        .bind(after.as_ref().map(|(ts, _)| *ts))
        .bind(after.as_ref().map(|(_, proof_id)| proof_id.as_str()))
        .bind(RECONCILE_BATCH)
        .fetch_all(pool)
        .await
        .map_err(|e| format!("query rows needing reconciliation: {e}"))?;

        let batch_len = rows.len();
        batches_done += 1;
        if let Some(last) = rows.last() {
            after = Some((last.ts, last.proof_id.clone()));
        }

        for row in rows {
            report.scanned += 1;
            let value_hash: [u8; 32] = match hex::decode(&row.content_hash) {
                Ok(bytes) if bytes.len() == 32 => match bytes.try_into() {
                    Ok(value) => value,
                    Err(_) => {
                        report.skipped += 1;
                        continue;
                    }
                },
                _ => {
                    tracing::warn!(
                        "reconcile: {} has a non-32-byte content_hash; leaving the flag FALSE",
                        row.proof_id
                    );
                    report.skipped += 1;
                    continue;
                }
            };
            let Ok(version_u64) = u64::try_from(row.version) else {
                tracing::warn!(
                    "reconcile: {} has a negative version; leaving the flag FALSE",
                    row.proof_id
                );
                report.skipped += 1;
                continue;
            };
            let record_key =
                olympus_crypto::record_key(&row.record_type, &row.record_id, version_u64);
            let key = olympus_crypto::smt::shard_record_key(&row.shard_id, &record_key);

            let proved = match tree.prove(&key).await {
                Ok(olympus_crypto::smt::Proof::Existence(p)) => Some(p.value_hash),
                Ok(olympus_crypto::smt::Proof::NonExistence(_)) => None,
                Err(e) => {
                    tracing::warn!("reconcile: prove {}: {e}", row.proof_id);
                    report.failed += 1;
                    continue;
                }
            };

            if reconcile_decision(proved, value_hash) == ReconcileDecision::KeepPending {
                report.skipped += 1;
                continue;
            }

            match sqlx::query(
                "UPDATE ingest_records SET smt_committed = TRUE
                 WHERE proof_id = $1 AND smt_committed = FALSE",
            )
            .bind(&row.proof_id)
            .execute(pool)
            .await
            {
                Ok(result) if result.rows_affected() == 1 => report.marked += 1,
                // Another pass marked it between the SELECT and this UPDATE.
                Ok(_) => report.skipped += 1,
                Err(e) => {
                    tracing::warn!("reconcile: set flag {}: {e}", row.proof_id);
                    report.failed += 1;
                }
            }
        }

        match batch_outcome(batch_len, batches_done) {
            outcome @ (BatchOutcome::Done | BatchOutcome::More) => {
                report.more = outcome == BatchOutcome::More;
                report.next_after = next_cursor(outcome, &after);
                break;
            }
            BatchOutcome::Continue => {}
        }
    }

    Ok(report)
}

/// Reconciliation parameters: legacy development query or v2 signed
/// JSON body. A versioned path is essential: an old node would otherwise
/// accept the signed envelope and silently ignore the requested scope.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileQuery {
    #[serde(default)]
    pub shard_id: Option<String>,
    /// Resume position from a report that returned `more: true`.
    #[serde(default)]
    pub after_ts: Option<i64>,
    #[serde(default)]
    pub after_proof_id: Option<String>,
}

/// The payload contains just a small shard name and cursor. The signed
/// middleware separately bounds the envelope; this also protects unsigned
/// development calls, regardless of the router-wide limit.
pub(crate) const RECONCILE_BODY_LIMIT: usize = 4 * 1024;

fn json_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn empty_object(body: &[u8]) -> bool {
    body.iter()
        .copied()
        .filter(|byte| !json_whitespace(*byte))
        .eq(b"{}".iter().copied())
}

/// Old path: query-only or unscoped signed {}. V2: JSON-object-only.
/// Never let a new scoped payload run against a legacy, body-blind node.
fn resolve_params(
    versioned: bool,
    has_query: bool,
    query: ReconcileQuery,
    body: &[u8],
) -> Result<ReconcileQuery, &'static str> {
    if !versioned {
        if body.iter().copied().all(json_whitespace) || (!has_query && empty_object(body)) {
            return Ok(query);
        }
        return Err("Use /federation/smt-reconcile/v2 for JSON reconciliation parameters.");
    }
    if has_query || query != ReconcileQuery::default() {
        return Err("The v2 route accepts JSON body parameters only, not a query string.");
    }
    const BAD_BODY: &str =
        "Body must be a JSON object with only shard_id, after_ts and after_proof_id.";
    // Serde's struct decoder also accepts arrays. Require an object before
    // deserializing directly to the closed DTO: a Value intermediate would
    // collapse duplicate keys (including escaped aliases) before validation.
    if body.iter().copied().find(|byte| !json_whitespace(*byte)) != Some(b'{') {
        return Err(BAD_BODY);
    }
    serde_json::from_slice::<ReconcileQuery>(body).map_err(|_| BAD_BODY)
}

/// Authorize the resolved principal before polling any body bytes. The
/// signed middleware handles its larger envelope independently of this cap.
async fn read_reconcile_body(is_admin: bool, body: Body) -> Result<Bytes, ApiError> {
    if !is_admin {
        return Err(err(
            StatusCode::FORBIDDEN,
            "admin role and admin scope required",
        ));
    }
    to_bytes(body, RECONCILE_BODY_LIMIT).await.map_err(|error| {
        if std::error::Error::source(&error)
            .is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
        {
            err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body too large for reconciliation parameters.",
            )
        } else {
            err(
                StatusCode::BAD_REQUEST,
                "Could not read reconciliation body.",
            )
        }
    })
}

/// Both reconciliation routes are admin-only, idempotent, and local-only.
pub(crate) async fn reconcile_smt_handler(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    Query(query): Query<ReconcileQuery>,
    request: Request,
) -> Result<Json<ReconciliationReport>, ApiError> {
    let versioned = request.uri().path() == FEDERATION_SMT_RECONCILE_V2;
    let has_query = request.uri().query().is_some_and(|query| !query.is_empty());
    let body = read_reconcile_body(auth.has_admin_authority(), request.into_body()).await?;
    let query = resolve_params(versioned, has_query, query, &body)
        .map_err(|detail| err(StatusCode::UNPROCESSABLE_ENTITY, detail))?;
    if let Some(shard_id) = &query.shard_id {
        if !sanitize_shard(shard_id) {
            return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "Invalid shard_id."));
        }
    }
    let after = parse_cursor(query.after_ts, query.after_proof_id)
        .map_err(|detail| err(StatusCode::UNPROCESSABLE_ENTITY, detail))?;
    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;
    let report = reconcile_smt_committed(pool, query.shard_id.as_deref(), after)
        .await
        .map_err(|e| {
            tracing::error!("reconcile: {e}");
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Reconciliation failed partway through; it is safe to re-run.",
            )
        })?;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_is_reported_only_when_the_batch_budget_stops_a_full_walk() {
        let full = RECONCILE_BATCH as usize;
        assert_eq!(batch_outcome(0, 1), BatchOutcome::Done);
        assert_eq!(batch_outcome(full - 1, 1), BatchOutcome::Done);
        assert_eq!(
            batch_outcome(full, RECONCILE_MAX_BATCHES - 1),
            BatchOutcome::Continue
        );
        assert_eq!(
            batch_outcome(full, RECONCILE_MAX_BATCHES),
            BatchOutcome::More
        );
        // An exact multiple that has ended is Done, not More.
        assert_eq!(
            batch_outcome(0, RECONCILE_MAX_BATCHES + 1),
            BatchOutcome::Done
        );
    }

    #[test]
    fn legacy_and_versioned_parameter_contracts_do_not_overlap() {
        let from_query = ReconcileQuery {
            shard_id: Some("files".to_owned()),
            ..ReconcileQuery::default()
        };
        assert_eq!(
            resolve_params(false, true, from_query, b""),
            Ok(ReconcileQuery {
                shard_id: Some("files".to_owned()),
                ..ReconcileQuery::default()
            })
        );
        assert_eq!(
            resolve_params(false, false, ReconcileQuery::default(), b" { } "),
            Ok(ReconcileQuery::default())
        );
        let scoped_body = br#"{"after_proof_id":"p1","after_ts":7,"shard_id":"files"}"#;
        // An old unversioned client cannot accidentally perform a scoped
        // request against the body-blind legacy handler on a new node.
        assert!(resolve_params(false, false, ReconcileQuery::default(), scoped_body).is_err());
        assert!(resolve_params(
            false,
            false,
            ReconcileQuery::default(),
            br#"{"shard_id":null}"#
        )
        .is_err());
        assert_eq!(
            resolve_params(true, false, ReconcileQuery::default(), scoped_body),
            Ok(ReconcileQuery {
                shard_id: Some("files".to_owned()),
                after_ts: Some(7),
                after_proof_id: Some("p1".to_owned()),
            })
        );
        assert_eq!(
            resolve_params(true, false, ReconcileQuery::default(), b"{}"),
            Ok(ReconcileQuery::default())
        );
        assert!(resolve_params(true, true, ReconcileQuery::default(), scoped_body).is_err());
        assert!(resolve_params(true, false, ReconcileQuery::default(), b"").is_err());
    }

    #[test]
    fn v2_rejects_ambiguous_or_malformed_json_before_reconciliation() {
        for body in [
            br#"{"shard":"files"}"#.as_slice(),
            b"[]",
            b"null",
            br#"{"shard_id":"first","shard_id":"second"}"#,
            br#"{"shard_id":null,"shard_id":"files"}"#,
            br#"{"shard_id":"first","shard_\u0069d":"second"}"#,
            br#"{"after_ts":1,"after_ts":2}"#,
            br#"{"after_ts":1.5}"#,
            br#"{"after_ts":9223372036854775808}"#,
            br#"{"shard_id":{}}"#,
            br#"{} {}"#,
            b"{",
        ] {
            assert!(
                resolve_params(true, false, ReconcileQuery::default(), body).is_err(),
                "{body:?}"
            );
        }
    }

    #[tokio::test]
    async fn reconcile_authorizes_before_reading_and_bounds_admin_body() {
        let oversized = vec![b' '; RECONCILE_BODY_LIMIT + 1];
        assert_eq!(
            read_reconcile_body(false, Body::from(oversized.clone()))
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        let (status, Json(detail)) = read_reconcile_body(true, Body::from(oversized))
            .await
            .expect_err("one byte over the limit");
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            detail["error"],
            "Request body too large for reconciliation parameters."
        );
        assert_eq!(
            read_reconcile_body(true, Body::from(vec![b' '; RECONCILE_BODY_LIMIT]))
                .await
                .unwrap()
                .len(),
            RECONCILE_BODY_LIMIT
        );
    }

    #[tokio::test]
    async fn handler_refuses_bad_inputs_before_any_database_work() {
        let invoke = |path: &'static str,
                      query: ReconcileQuery,
                      body: &'static [u8],
                      role: &'static str| async move {
            let auth = AuthenticatedKey {
                db_id: uuid::Uuid::new_v4(),
                user_id: uuid::Uuid::new_v4(),
                legacy_scopes: vec!["admin".into()],
                scopes: vec!["admin".into()],
                name: "test-only".into(),
                user_role: role.into(),
            };
            let request = axum::http::Request::builder()
                .uri(path)
                .body(Body::from(body))
                .unwrap();
            reconcile_smt_handler(State(AppState::new(None)), auth, Query(query), request)
                .await
                .unwrap_err()
                .0
        };
        assert_eq!(
            invoke(
                FEDERATION_SMT_RECONCILE_V2,
                ReconcileQuery::default(),
                b"[]",
                "user"
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            invoke(
                FEDERATION_SMT_RECONCILE_V2,
                ReconcileQuery::default(),
                b"[]",
                "admin"
            )
            .await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            invoke(
                FEDERATION_SMT_RECONCILE_V2,
                ReconcileQuery::default(),
                br#"{"after_ts":7}"#,
                "admin"
            )
            .await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        // A well-formed authorized request reaches the (deliberately absent)
        // database; no real ledger or PostgreSQL is needed for these controls.
        assert_eq!(
            invoke(
                FEDERATION_SMT_RECONCILE_V2,
                ReconcileQuery::default(),
                br#"{"shard_id":"files","after_ts":7,"after_proof_id":"p1"}"#,
                "admin"
            )
            .await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            invoke(
                crate::api::admin_routes::FEDERATION_SMT_RECONCILE,
                ReconcileQuery::default(),
                b"{}",
                "admin"
            )
            .await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn cursor_query_requires_both_halves() {
        assert_eq!(parse_cursor(None, None), Ok(None));
        assert_eq!(
            parse_cursor(Some(7), Some("proof".to_owned())),
            Ok(Some((7, "proof".to_owned())))
        );
        assert!(parse_cursor(Some(7), None).is_err());
        assert!(parse_cursor(None, Some("proof".to_owned())).is_err());
    }

    #[test]
    fn report_serializes_the_resume_cursor_in_camel_case_and_omits_it_when_done() {
        let done = serde_json::to_value(ReconciliationReport::default()).expect("serialize");
        assert!(done.get("nextAfter").is_none());

        let more = ReconciliationReport {
            more: true,
            next_after: Some(ReconcileCursor {
                ts: 1_700,
                proof_id: "proof-z".to_owned(),
            }),
            ..ReconciliationReport::default()
        };
        let json = serde_json::to_value(more).expect("serialize");
        assert_eq!(json["nextAfter"]["ts"], 1_700);
        assert_eq!(json["nextAfter"]["proofId"], "proof-z");
        assert_eq!(json["more"], true);
    }

    #[test]
    fn a_capped_walk_returns_the_cursor_past_the_scanned_prefix() {
        let last = Some((1_700i64, "proof-z".to_owned()));
        assert_eq!(
            next_cursor(BatchOutcome::More, &last),
            Some(ReconcileCursor {
                ts: 1_700,
                proof_id: "proof-z".to_owned(),
            }),
            "the next call must resume past rows that were skipped, not re-scan them"
        );
        assert_eq!(next_cursor(BatchOutcome::Done, &last), None);
        assert_eq!(next_cursor(BatchOutcome::More, &None), None);
    }

    #[test]
    fn reconciliation_marks_only_the_rows_own_leaf() {
        assert_eq!(
            reconcile_decision(Some([7u8; 32]), [7u8; 32]),
            ReconcileDecision::Mark
        );
        assert_eq!(
            reconcile_decision(Some([8u8; 32]), [7u8; 32]),
            ReconcileDecision::KeepPending,
            "a leaf holding another record's hash must never be claimed"
        );
        assert_eq!(
            reconcile_decision(None, [7u8; 32]),
            ReconcileDecision::KeepPending
        );
    }
}
