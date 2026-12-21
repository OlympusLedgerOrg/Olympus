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
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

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

/// Largest request body the route reads. The three parameters fit in well
/// under 1 KiB; the cap stops an admin-scoped caller from making the handler
/// buffer up to the server-wide limit before the parameters are parsed.
pub(crate) const RECONCILE_BODY_LIMIT: usize = 4 * 1024;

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

/// Validate the both-or-neither resume pair from the query string.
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

/// Reconciliation parameters. Sent as the JSON body, or (unsigned
/// development calls only) as the query string. The ADR-0036 signed-admin
/// gate, mandatory in production, refuses any query string because the
/// signature does not cover it, so the body is the only way a production
/// operator can name a shard or resume from a cursor (audit V9-A2).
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

/// Pick the parameters from the body or the query string, never a mix:
/// an empty (or whitespace-only) body means "use the query", and a body
/// alongside a non-empty query is refused rather than merged.
fn resolve_params(query: ReconcileQuery, body: &[u8]) -> Result<ReconcileQuery, &'static str> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(query);
    }
    if query != ReconcileQuery::default() {
        return Err(
            "Send reconciliation parameters in the JSON body or the query string, not both.",
        );
    }
    const BAD_BODY: &str =
        "Body must be a JSON object with only shard_id, after_ts and after_proof_id.";
    // serde reads a struct from a JSON array too; only an object is accepted.
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(value @ serde_json::Value::Object(_)) => {
            serde_json::from_value(value).map_err(|_| BAD_BODY)
        }
        _ => Err(BAD_BODY),
    }
}

/// Read the request body, refusing more than [`RECONCILE_BODY_LIMIT`] bytes
/// with `413` instead of buffering up to the server-wide limit.
async fn read_params_body(body: Body) -> Result<Bytes, ApiError> {
    to_bytes(body, RECONCILE_BODY_LIMIT).await.map_err(|_| {
        err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request body too large for reconciliation parameters.",
        )
    })
}

/// `POST /federation/smt-reconcile` — admin-only, idempotent, local listener
/// only (ADR-0031 §4's operator step). The body is read only after the
/// admin check, and only up to [`RECONCILE_BODY_LIMIT`].
pub(crate) async fn reconcile_smt_handler(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    Query(query): Query<ReconcileQuery>,
    body: Body,
) -> Result<Json<ReconciliationReport>, ApiError> {
    if !auth.has_admin_authority() {
        return Err(err(
            StatusCode::FORBIDDEN,
            "admin role and admin scope required",
        ));
    }
    let body = read_params_body(body).await?;
    let query = resolve_params(query, &body)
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

    #[tokio::test]
    async fn params_body_over_the_limit_is_refused_413() {
        let fits = vec![b' '; RECONCILE_BODY_LIMIT];
        let read = read_params_body(Body::from(fits))
            .await
            .expect("at the limit");
        assert_eq!(read.len(), RECONCILE_BODY_LIMIT);

        let over = vec![b' '; RECONCILE_BODY_LIMIT + 1];
        let (status, Json(detail)) = read_params_body(Body::from(over))
            .await
            .expect_err("one byte over the limit");
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            detail["error"],
            "Request body too large for reconciliation parameters."
        );
    }

    #[test]
    fn parameters_come_from_the_body_or_the_query_never_both() {
        let from_query = ReconcileQuery {
            shard_id: Some("files".to_owned()),
            ..ReconcileQuery::default()
        };
        // No body: the query string is used (unsigned development calls).
        assert_eq!(
            resolve_params(from_query, b""),
            Ok(ReconcileQuery {
                shard_id: Some("files".to_owned()),
                ..ReconcileQuery::default()
            })
        );
        // Body only: what a signed production call sends, since the
        // signed-admin gate refuses every query string.
        assert_eq!(
            resolve_params(
                ReconcileQuery::default(),
                br#"{"after_proof_id":"p1","after_ts":7,"shard_id":"files"}"#
            ),
            Ok(ReconcileQuery {
                shard_id: Some("files".to_owned()),
                after_ts: Some(7),
                after_proof_id: Some("p1".to_owned()),
            })
        );
        assert_eq!(
            resolve_params(ReconcileQuery::default(), b"{}"),
            Ok(ReconcileQuery::default())
        );
        // Both at once is refused, not merged.
        assert_eq!(
            resolve_params(
                ReconcileQuery {
                    after_ts: Some(7),
                    ..ReconcileQuery::default()
                },
                br#"{"shard_id":"files"}"#
            ),
            Err("Send reconciliation parameters in the JSON body or the query string, not both.")
        );
        // Unknown fields and non-objects are refused by name.
        let bad_body =
            Err("Body must be a JSON object with only shard_id, after_ts and after_proof_id.");
        assert_eq!(
            resolve_params(ReconcileQuery::default(), br#"{"shard":"files"}"#),
            bad_body
        );
        assert_eq!(resolve_params(ReconcileQuery::default(), b"[]"), bad_body);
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
