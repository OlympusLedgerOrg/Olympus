//! `POST /ingest/files` handler: multipart parsing/validation, the
//! unconditional shard-authorization gate, and the atomic ingest transaction
//! (advisory lock → upsert → snapshot → commit). Moved verbatim out of
//! `files.rs` (pure code motion).

use axum::{
    extract::{Multipart, State},
    http::StatusCode,
    Json,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::cpu::run_ingest_parse;
use super::parser_smt::{commit_to_parser_smt, ParserLeafCommit};
use super::snapshot::{acquire_shard_lock, build_snapshot_in_tx, prepare_commitment};
use crate::api::ingest::*;
use crate::api::middleware::auth::{AuthenticatedKey, RateLimit};
use crate::state::{self, AppState};

// ── Route: POST /ingest/files ─────────────────────────────────────────────────
//
// Multipart file upload. content_hash = plain BLAKE3 of the committed bytes.
// For most files those are the raw upload, identical to what the in-browser
// hasher computes. An upload *declared* JSON is canonicalized first (see
// `canonicalize_declared_json`), so its committed bytes are the canonical form.

const FILE_MAX_BYTES: usize = 100 * 1024 * 1024; // 100 MB

// Reserve a slot before polling the multipart stream, not just before parsing.
// The request body and any queued parse still retain the uploaded bytes.
const MAX_CONCURRENT_BUFFERED_UPLOADS: usize = 2;
static UPLOAD_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_BUFFERED_UPLOADS);

/// Largest upload declared JSON that is canonicalized. The canonicalizer holds
/// the document as a `Vec<char>` (4 bytes per character), so the 100 MB file
/// cap would allow a 400 MB allocation per request. Canonicalization proofs
/// (ADR-0040) cap their source at 1 MiB, so a JSON record above that commits
/// but cannot carry one.
const JSON_CANONICALIZE_MAX_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

/// The `scheme` recorded in `ingest_records.canonicalization` for a record
/// whose committed bytes are `olympus_crypto::canonical` output.
const CANONICAL_JSON_SCHEME: &str = "olympus-canonical-json";

/// Whether the multipart `file` part declares itself JSON: a `Content-Type`
/// of `application/json` or any `+json` suffix type, or a `.json` file name.
///
/// The declaration, not the bytes, decides. Sniffing would canonicalize any
/// text file that happens to parse as JSON (`42`, `true`, `"x"`) and so change
/// its content hash without the uploader asking.
fn declares_json(content_type: Option<&str>, file_name: Option<&str>) -> bool {
    let type_is_json = content_type.is_some_and(|ct| {
        let essence = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        essence == "application/json" || essence.ends_with("+json")
    });
    let name_is_json = file_name.is_some_and(|n| n.to_ascii_lowercase().ends_with(".json"));
    type_is_json || name_is_json
}

/// Canonicalize an upload declared JSON (ADR-0045 step 5 binding).
///
/// Returns the bytes to commit and, for a JSON upload, the
/// `ingest_records.canonicalization` value. The canonical bytes *are* the
/// record: its content hash, Poseidon snapshot leaf, parser-SMT `value_hash`
/// and redaction segments all derive from them, so `value_hash` equals a
/// canonicalization receipt's `canonical_digest` for the same document, and two
/// encodings of one JSON value are one record. The raw upload's BLAKE3 is kept
/// in the metadata as `source_content_hash`; it is informational and bound
/// into nothing.
///
/// An upload that declares JSON but does not canonicalize is refused rather
/// than committed raw: committing it raw would give a JSON-named record a hash
/// no canonicalization proof can ever match.
///
/// `keep_raw_bytes` is set for an upload that claims to be a redaction of a
/// committed record. A real one is a byte-level derivative, zero-filled in
/// place by a `Segmenter`, so it must commit exactly as produced and is
/// generally no longer valid JSON. The caller must first resolve the claimed
/// `original_hash` to a committed record in the same shard (audit Slice 6
/// M1). That shows the original exists, not that this file came from it, so
/// receipts report it as a claim (see `row_to_proof_response`). The 16 MiB cap
/// applies to declared JSON regardless: it is a resource bound, not a format
/// choice.
fn canonicalize_declared_json(
    bytes: Vec<u8>,
    declared_json: bool,
    keep_raw_bytes: bool,
) -> Result<(Vec<u8>, Option<String>), ApiError> {
    if declared_json && bytes.len() > JSON_CANONICALIZE_MAX_BYTES {
        return Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "JSON upload exceeds the 16 MiB canonicalization limit.",
        ));
    }
    if !declared_json || keep_raw_bytes {
        return Ok((bytes, None));
    }
    let canonical = olympus_crypto::canonical::canonicalize_bytes(&bytes).map_err(|e| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("File is declared JSON but does not canonicalize: {e}"),
        )
    })?;
    let metadata = serde_json::json!({
        "scheme": CANONICAL_JSON_SCHEME,
        "source_content_hash": blake3::hash(&bytes).to_hex().to_string(),
    })
    .to_string();
    Ok((canonical, Some(metadata)))
}

/// Domain tag for the per-record ledger entry hash (audit finding 7).
///
/// V3 binds the record's full location (`shard_id`, `record_id`, `record_type`,
/// `version`), identity (`content_hash`, `proof_id`), and provenance labels
/// (`original_hash`, canonicalization metadata), each length-prefixed so no
/// field boundary is ambiguous. V2 omitted the provenance labels, so a
/// database mutation of `original_hash` left the entry hash unchanged
/// (audit Slice 6 M1); V1 hashed only `content_hash` and `proof_id` joined
/// with raw `|` separators. Optional fields are tagged (`0x00` absent,
/// `0x01` + length-prefixed value present) so absent, empty and present
/// values can never alias.
const LEDGER_ENTRY_DOMAIN: &[u8] = b"OLY:LEDGER_ENTRY:V3";

#[allow(clippy::too_many_arguments)]
fn ledger_entry_hash(
    shard_id: &str,
    record_id: &str,
    record_type: &str,
    version: i32,
    content_hash: &str,
    proof_id: &str,
    original_hash: Option<&str>,
    canonicalization: Option<&str>,
) -> String {
    use olympus_crypto::length_prefixed as lp;
    fn update_optional(h: &mut blake3::Hasher, value: Option<&str>) {
        match value {
            None => {
                h.update(&[0u8]);
            }
            Some(v) => {
                h.update(&[1u8]);
                h.update(&olympus_crypto::length_prefixed(v.as_bytes()));
            }
        }
    }
    let mut h = blake3::Hasher::new();
    h.update(LEDGER_ENTRY_DOMAIN);
    h.update(&lp(shard_id.as_bytes()));
    h.update(&lp(record_id.as_bytes()));
    h.update(&lp(record_type.as_bytes()));
    h.update(&(version as u64).to_be_bytes());
    h.update(&lp(content_hash.as_bytes()));
    h.update(&lp(proof_id.as_bytes()));
    update_optional(&mut h, original_hash);
    update_optional(&mut h, canonicalization);
    h.finalize().to_hex().to_string()
}

/// The identity a deduplicated re-upload must match, field by field.
///
/// Audit Slice 6 M2: the conflict key is `(content_hash, shard_id)` alone,
/// so identical bytes re-uploaded under another `record_id`, `version`,
/// `record_type`/`original_hash` or canonicalization claim previously
/// returned deduplicated success for an identity that was never recorded.
/// Returns the first mismatching field name, or `None` for an exact
/// re-upload. Canonicalization compares presence (scheme), not the metadata
/// string: two encodings of one JSON value share the canonical record but
/// carry different `source_content_hash` values.
#[allow(clippy::too_many_arguments)]
fn dedup_identity_mismatch(
    stored_record_id: &str,
    stored_version: i32,
    stored_record_type: &str,
    stored_original_hash: Option<&str>,
    stored_canonicalized: bool,
    requested_record_id: &str,
    requested_version: i32,
    requested_record_type: &str,
    requested_original_hash: Option<&str>,
    requested_canonicalized: bool,
) -> Option<&'static str> {
    if stored_record_id != requested_record_id {
        Some("record_id")
    } else if stored_version != requested_version {
        Some("version")
    } else if stored_record_type != requested_record_type {
        Some("record_type")
    } else if stored_original_hash != requested_original_hash {
        Some("original_hash")
    } else if stored_canonicalized != requested_canonicalized {
        Some("canonicalization")
    } else {
        None
    }
}

/// Require the independent redaction blinding secret only when this upload can
/// produce an object-level redaction manifest. Opaque binaries and other
/// intrinsically non-redactable inputs retain the documented chunk commitment
/// path and do not need redaction key material.
fn requires_redaction_blind_secret(bytes: &[u8]) -> bool {
    crate::zk::segment::detect_format(bytes).is_some()
}

pub(in crate::api::ingest) async fn ingest_file(
    State(state): State<AppState>,
    auth: AuthenticatedKey,
    _rl: RateLimit,
    multipart: Multipart,
) -> Result<(StatusCode, Json<CommitResult>), ApiError> {
    ingest_file_with_slots(state, auth, multipart, &UPLOAD_SLOTS).await
}

async fn ingest_file_with_slots(
    state: AppState,
    auth: AuthenticatedKey,
    mut multipart: Multipart,
    slots: &'static Semaphore,
) -> Result<(StatusCode, Json<CommitResult>), ApiError> {
    if !auth.has_scope("write") && !auth.has_scope("ingest") && !auth.has_scope("admin") {
        return Err(err(
            StatusCode::FORBIDDEN,
            "API key lacks required scope (write, ingest, or admin).",
        ));
    }
    let upload_slot = slots.try_acquire().map_err(|_| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "File upload capacity is full; retry shortly.",
        )
    })?;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut file_declared_json = false;
    let mut shard_id = "files".to_owned();
    let mut record_id_opt: Option<String> = None;
    let mut version: i32 = 1;
    let mut original_hash_opt: Option<String> = None;
    // Caller-chosen redaction granularity (ADR-0029 B1, revised). Absent/empty →
    // the legacy object-level API default; an explicit Word request is strict.
    let mut granularity = crate::zk::segment::RedactionGranularity::default();

    while let Some(field) = multipart.next_field().await.map_err(|e| {
        err(
            StatusCode::BAD_REQUEST,
            &format!("Multipart read error: {e}"),
        )
    })? {
        let name = field.name().unwrap_or("").to_owned();
        match name.as_str() {
            "file" => {
                file_declared_json = declares_json(field.content_type(), field.file_name());
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("File read error: {e}")))?;
                if bytes.len() > FILE_MAX_BYTES {
                    return Err(err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "File exceeds 100 MB limit.",
                    ));
                }
                file_bytes = Some(bytes.to_vec());
            }
            "shard_id" => {
                // F-8: same validator the legacy `commit_records` handler
                // (removed under H-5) used, applied at the
                // multipart parse boundary so a non-empty but malformed
                // shard_id can't reach downstream canonicalization or SQL.
                // Propagate a UTF-8 / multipart decode failure as 400 instead
                // of silently substituting an empty string (CodeRabbit
                // review on PR #1054) — otherwise malformed bytes would
                // bypass `sanitize_shard` and fall through to the default.
                let text = field.text().await.map_err(|e| {
                    err(
                        StatusCode::BAD_REQUEST,
                        &format!("shard_id field decode error: {e}"),
                    )
                })?;
                if !text.is_empty() {
                    if !sanitize_shard(&text) {
                        return Err(err(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "shard_id must be 1–128 chars of [A-Za-z0-9:._-] (audit F-8)",
                        ));
                    }
                    shard_id = text;
                }
            }
            "record_id" => {
                // F-8: cap record_id to a sane upper bound and reject control
                // chars / non-printable input before it lands in any log line,
                // canonical JSON blob, or DB row. Same decode-error rule as
                // shard_id (see above).
                let text = field.text().await.map_err(|e| {
                    err(
                        StatusCode::BAD_REQUEST,
                        &format!("record_id field decode error: {e}"),
                    )
                })?;
                if !text.is_empty() {
                    if text.len() > 256 || text.chars().any(|c| c.is_control()) {
                        return Err(err(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "record_id must be ≤256 chars and contain no control characters (audit F-8)",
                        ));
                    }
                    record_id_opt = Some(text);
                }
            }
            "version" => {
                // Audit finding 6: don't silently coerce a malformed version
                // to 1 — that collapses an empty/garbage version and an
                // explicit "1" onto the same record key. Empty/absent keeps
                // the default; anything present must parse to a positive int.
                let text = field.text().await.map_err(|e| {
                    err(
                        StatusCode::BAD_REQUEST,
                        &format!("version field decode error: {e}"),
                    )
                })?;
                let text = text.trim();
                if !text.is_empty() {
                    match text.parse::<i32>() {
                        Ok(v) if v >= 1 => version = v,
                        _ => {
                            return Err(err(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "version must be a positive integer.",
                            ))
                        }
                    }
                }
            }
            "original_hash" => {
                // Mirror the other text fields: a multipart decode failure is a
                // client error (400), not a silently-empty value.
                let text = field.text().await.map_err(|e| {
                    err(
                        StatusCode::BAD_REQUEST,
                        &format!("original_hash field decode error: {e}"),
                    )
                })?;
                let text = text.trim().to_lowercase();
                // Empty/absent => not a redaction (unchanged). A present,
                // non-empty value must be a valid 64-char hex digest — reject a
                // malformed one with 422 instead of silently committing the
                // file as a normal upload (consistent with shard_id/record_id).
                if !text.is_empty() {
                    if text.len() != 64 || !text.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err(err(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "original_hash must be a 64-character hex string.",
                        ));
                    }
                    original_hash_opt = Some(text);
                }
            }
            "granularity" => {
                // ADR-0029 B1 (revised): opt into a redaction granularity.
                // `object` (default) or `word`. Fail-closed on an unknown value
                // rather than silently committing at the default, consistent with
                // the other typed fields (shard_id/version/original_hash).
                let text = field.text().await.map_err(|e| {
                    err(
                        StatusCode::BAD_REQUEST,
                        &format!("granularity field decode error: {e}"),
                    )
                })?;
                // Lowercase before matching so human/multipart callers can pass
                // `Word` / `OBJECT`, mirroring the `original_hash` normalization.
                let text = text.trim().to_lowercase();
                if !text.is_empty() {
                    granularity = crate::zk::segment::RedactionGranularity::from_str_opt(&text)
                        .ok_or_else(|| {
                            err(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                "granularity must be \"object\" or \"word\".",
                            )
                        })?;
                }
            }
            _ => {
                let _ = field.bytes().await;
            } // discard unknown fields
        }
    }

    let bytes =
        file_bytes.ok_or_else(|| err(StatusCode::UNPROCESSABLE_ENTITY, "Missing 'file' field."))?;
    if !sanitize_shard(&shard_id) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "Invalid shard_id."));
    }
    // Fail closed on missing redaction key material before any database
    // access, as before; the post-canonicalization check below re-checks the
    // committed bytes.
    if requires_redaction_blind_secret(&bytes)
        && state::secret_bytes(&state.redaction_blind_secret).is_none()
    {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "OLYMPUS_REDACTION_BLIND_SECRET unavailable — cannot ingest object-redactable documents.",
        ));
    }

    let pool = state
        .pool
        .as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable."))?;

    // Operator-controlled shard creation (fail-closed): the target shard must be
    // registered + active, and this key must be authorized to write to it.
    // Checked before any DB write or snapshot work. See api::shards.
    crate::api::shards::authorize_write(&state, &auth, &shard_id).await?;

    // Audit Slice 6 M1: an `original_hash` label earns the redaction
    // canonicalization exemption only by resolving to an existing committed
    // record in the same shard. A fake 64-hex value previously suppressed
    // canonicalization, the 16 MiB cap and invalid-JSON refusal, and minted
    // a `redaction` record pointing at nothing. Nothing here compares the two
    // files, so the label stays the uploader's claim: only a signed redaction
    // bundle, checked offline, shows that one came from the other.
    let claims_original = match &original_hash_opt {
        None => false,
        Some(original_hash) => {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM ingest_records \
                 WHERE shard_id = $1 AND content_hash = $2)",
            )
            .bind(&shard_id)
            .bind(original_hash)
            .fetch_one(pool)
            .await
            .map_err(|e| {
                tracing::error!("ingest_file original_hash existence check failed: {e}");
                err(StatusCode::INTERNAL_SERVER_ERROR, "Ingest failed.")
            })?;
            if !exists {
                return Err(err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "original_hash does not resolve to a committed record in this shard.",
                ));
            }
            true
        }
    };

    // Before every hash and redaction check below: from here on `bytes` is
    // what the record commits.
    let (bytes, canonicalization) =
        canonicalize_declared_json(bytes, file_declared_json, claims_original)?;

    // A redactable input must never silently fall back to a chunk-only commitment
    // merely because production key material is missing. Opaque inputs remain
    // on their intentional chunk path.
    let redaction_candidate = requires_redaction_blind_secret(&bytes);
    if redaction_candidate && state::secret_bytes(&state.redaction_blind_secret).is_none() {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "OLYMPUS_REDACTION_BLIND_SECRET unavailable — cannot ingest object-redactable documents.",
        ));
    }

    // Plain BLAKE3 of the committed bytes, no domain prefix. For a non-JSON
    // upload that is the raw file, matching the browser hasher.
    let content_hash = blake3::hash(&bytes).to_hex().to_string();
    // Audit finding 1: default the record identity to the content hash. Two
    // distinct files committed without an explicit record_id previously both
    // got record_id="record" and so collided on a single parser-SMT key
    // (shard/type/"record"/version), where the second silently overwrote the
    // first's leaf. Defaulting to the content hash gives each distinct file a
    // distinct identity (and keeps identical bytes idempotent).
    let record_id = record_id_opt.unwrap_or_else(|| content_hash.clone());
    let proof_id = Uuid::new_v4().to_string();
    let now = naive_utc();

    let record_type = if original_hash_opt.is_some() {
        "redaction"
    } else {
        "file"
    };

    // Audit finding 7 + Slice 6 M1: bind the entry hash to the record's full
    // location, identity and provenance labels (see `ledger_entry_hash`).
    let ledger_entry_hash = ledger_entry_hash(
        &shard_id,
        &record_id,
        record_type,
        version,
        &content_hash,
        &proof_id,
        original_hash_opt.as_deref(),
        canonicalization.as_deref(),
    );

    #[derive(sqlx::FromRow)]
    struct UpsertResult {
        proof_id: String,
        record_id: String,
        shard_id: String,
        content_hash: String,
        /// Stored identity and flag, not the request's: a re-upload is matched
        /// by content alone and may name another `record_id`, `version` or type.
        record_type: String,
        version: i32,
        original_hash: Option<String>,
        canonicalization: Option<String>,
        smt_committed: bool,
        is_new: bool,
        /// True iff the row already existed AND has a NULL `original_root`.
        /// Used to back-fill the Poseidon snapshot for legacy rows
        /// (pre-migration-0029 or pre-audit-H-5 JSON commits) on re-upload
        /// of the original bytes — the BLAKE3 content_hash matches, so the
        /// re-upload is a safe rematerialisation of the same logical record.
        needs_snapshot_backfill: bool,
    }

    // Single atomic transaction: advisory-lock the shard, INSERT the record,
    // then (if newly inserted) compute the BLAKE3 snapshot and UPDATE the
    // same row with all snapshot columns populated. Either the row is fully
    // written (record + snapshot) or nothing is written — there is no
    // intermediate "row present, snapshot NULL" state that would make
    // /zk_bundle return 503 for a freshly-committed record. The advisory
    // lock is also what serializes snapshot_index assignment across
    // concurrent ingests in the same shard.
    //
    // V8 audit: build the chunk tree and segment manifest now, on the blocking
    // pool behind a concurrency cap and deadline, before the transaction and
    // the shard lock below. A slow parse then holds neither, nor an async
    // worker. A re-upload of committed bytes builds it too and then discards
    // it; that costs CPU, never the lock.
    //
    // The presence gate above makes the secret `Some` for redactable inputs;
    // it is copied into a `Zeroizing` buffer for the blocking task.
    let parse_secret = if redaction_candidate {
        state::secret_bytes(&state.redaction_blind_secret).map(|s| zeroize::Zeroizing::new(*s))
    } else {
        None
    };
    let parse_hash = content_hash.clone();
    let parse_shard = shard_id.clone();
    // Keep the upload slot with the bytes even if the request times out
    // while the blocking parser is still running.
    let prepared = run_ingest_parse(move || {
        let _upload_slot = upload_slot;
        let upload_bytes = bytes;
        prepare_commitment(
            &upload_bytes,
            parse_secret.as_deref(),
            &parse_shard,
            granularity,
            &parse_hash,
        )
    })
    .await?;

    let mut tx = pool.begin().await.map_err(|e| {
        tracing::error!("ingest_file begin tx: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Ingest failed.")
    })?;
    acquire_shard_lock(&mut tx, &shard_id).await?;

    // ingest-01: the parser-bound SMT (parser_smt.rs) enforces record-identity
    // write-once, but its commit runs AFTER this transaction commits — so a
    // same-identity / different-content upload would otherwise get its Poseidon
    // snapshot signed and committed and only THEN be rejected 409, leaving a
    // durable signed row behind for an ingest we refused. Pre-check the committed
    // parser-SMT leaf for this identity here, inside the shard lock but BEFORE
    // any durability (the INSERT or snapshot work), and bail if the identity is
    // already bound to different content. The post-commit `update_batch_write_once`
    // stays the atomic backstop for the (shard-serialised) concurrent edge. A
    // probe READ ERROR fails closed (rolls the tx back with a 500) rather than
    // falling through: silently proceeding would sign + commit the snapshot and
    // only hit the conflict post-commit — exactly the durable-signed-row-behind-409
    // this guard exists to prevent.
    //
    // The check is authoritative and fail-closed: it probes BOTH `ingest_records`
    // (durable rows with `smt_committed = FALSE`, whose leaf is still pending) and
    // the SMT (committed leaves). Without the table check, a prior soft-fail row
    // would bypass the SMT probe and then conflict post-durability, emitting a 409
    // after sign/commit.
    //
    // The order matters. An earlier upload commits its leaf and then its flag
    // outside the shard lock, so it can finish while this request is between the
    // two reads. The flag only turns TRUE once the leaf is durable, so a row the
    // table check no longer sees as pending is a leaf the later SMT probe does
    // see. Probing the SMT first would miss that upload in both places and leave
    // a second durable row for the identity, which stops the shard's checkpoints.
    let new_vh = hex::decode(&content_hash)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| {
            err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "content_hash is not valid 32-byte hex.",
            )
        })?;
    let rk = olympus_crypto::record_key(record_type, &record_id, version as u64);
    let identity_key = olympus_crypto::smt::shard_record_key(&shard_id, &rk);

    // Check 1: probe `ingest_records` for a durable row at this identity whose
    // parser-SMT leaf is still pending.
    #[derive(sqlx::FromRow)]
    struct ExistingRecord {
        content_hash: String,
    }
    let table_row: Option<ExistingRecord> = sqlx::query_as::<_, ExistingRecord>(
        r#"
        SELECT content_hash
        FROM ingest_records
        WHERE shard_id = $1
          AND record_type = $2
          AND record_id = $3
          AND version = $4
          AND smt_committed = FALSE
        LIMIT 1
        "#,
    )
    .bind(&shard_id)
    .bind(record_type)
    .bind(&record_id)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("ingest_file identity pre-check table probe failed: {e}");
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Identity pre-check failed (table probe error).",
        )
    })?;
    if let Some(existing) = table_row {
        if existing.content_hash != content_hash {
            return Err(err(
                StatusCode::CONFLICT,
                "Record identity already committed with different content; the \
                 ledger is insert-only and refuses to overwrite a committed key \
                 (ADR-0031).",
            ));
        }
    }

    // Check 2: probe the parser-bound SMT for a committed leaf at this identity.
    let probe = crate::smt::PersistentSmt::open_deferred(crate::smt::PgBackend::new(pool.clone()));
    let smt_leaf = probe.get_leaf(&identity_key).await.map_err(|e| {
        tracing::error!("ingest_file identity pre-check SMT probe failed: {e}");
        err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Identity pre-check failed (SMT probe error).",
        )
    })?;
    if let Some(existing) = smt_leaf {
        // The key names the shard only by its 64-bit prefix. A leaf committed
        // by another shard sharing that prefix holds this key, and accepting
        // the upload would mark this shard's row committed against it, which
        // defers both shards' checkpoints (deep audit A5-P3-2).
        if existing.shard_id != shard_id {
            return Err(err(
                StatusCode::CONFLICT,
                "Another shard already holds this record key: the two shard ids \
                 share an SMT shard prefix. Register a different shard_id.",
            ));
        }
        if existing.value_hash != new_vh {
            return Err(err(
                StatusCode::CONFLICT,
                "Record identity already committed with different content; the \
                 ledger is insert-only and refuses to overwrite a committed key \
                 (ADR-0031).",
            ));
        }
    }

    let row: UpsertResult = sqlx::query_as::<_, UpsertResult>(
        r#"
        WITH ins AS (
            INSERT INTO ingest_records
                (proof_id, shard_id, record_type, record_id, version,
                 content_hash, ledger_entry_hash, merkle_root,
                 batch_id, poseidon_root, canonicalization, original_hash, ts)
            VALUES ($1, $2, $8, $3, $4, $5, $6, NULL, NULL, NULL, $10, $9, $7)
            ON CONFLICT (content_hash, shard_id) DO NOTHING
            RETURNING proof_id, record_id, shard_id, content_hash,
                      record_type, version, original_hash, canonicalization,
                      smt_committed,
                      TRUE AS is_new, FALSE AS needs_snapshot_backfill
        )
        SELECT proof_id, record_id, shard_id, content_hash,
               record_type, version, original_hash, canonicalization,
               smt_committed, is_new, needs_snapshot_backfill
        FROM ins
        UNION ALL
        SELECT proof_id, record_id, shard_id, content_hash,
               record_type, version, original_hash, canonicalization,
               smt_committed,
               FALSE AS is_new,
               (original_root IS NULL) AS needs_snapshot_backfill
        FROM ingest_records
        WHERE content_hash = $5
          AND shard_id = $2
          AND NOT EXISTS (SELECT 1 FROM ins)
        LIMIT 1
        "#,
    )
    .bind(&proof_id)
    .bind(&shard_id)
    .bind(&record_id)
    .bind(version)
    .bind(&content_hash)
    .bind(&ledger_entry_hash)
    .bind(now)
    .bind(record_type)
    .bind(&original_hash_opt)
    .bind(&canonicalization)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("ingest_file upsert failed: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Ingest failed.")
    })?;

    // Append the record to the shard's depth-32 BLAKE3 snapshot tree
    // (ADR-0048 step 4). Only a freshly-INSERTed row (`is_new`) is appended;
    // propagating an error rolls back the INSERT via the surrounding tx, so the
    // ingest fails atomically rather than leaving an un-provable row behind.
    //
    // `needs_snapshot_backfill` (an existing row with a NULL `original_root`)
    // can only be a row from before the BLAKE3 break: a new row always gets
    // its snapshot in this same transaction. Such a row belongs to the retired
    // Poseidon lineage and must not be adopted into the fresh one, so the
    // re-upload is refused with the same reset conflict as any other
    // pre-BLAKE3 shard content.
    // Audit Slice 6 M2: deduplicated success must be bound to the requested
    // identity. Identical bytes under a different record_id / version /
    // record_type / original_hash / canonicalization claim are a conflict,
    // not a success for an identity that was never recorded. Checked inside
    // the transaction, before commit, so refusing writes nothing.
    if !row.is_new {
        if let Some(field) = dedup_identity_mismatch(
            &row.record_id,
            row.version,
            &row.record_type,
            row.original_hash.as_deref(),
            row.canonicalization.is_some(),
            &record_id,
            version,
            record_type,
            original_hash_opt.as_deref(),
            canonicalization.is_some(),
        ) {
            return Err(err(
                StatusCode::CONFLICT,
                &format!(
                    "Content already committed in this shard under a different {field}; \
                     deduplication refused - the requested identity was not recorded."
                ),
            ));
        }
    }
    if row.needs_snapshot_backfill && !row.is_new {
        return Err(err(
            StatusCode::CONFLICT,
            &format!(
                "record {} predates the BLAKE3 snapshot tree (ADR-0048) and has no \
                 snapshot; it cannot join the new tree. Reset the development database \
                 to start a fresh ledger.",
                row.proof_id
            ),
        ));
    }
    //
    // `granularity` is therefore **first-write-wins**: it only steers the
    // segmentation when the snapshot is actually (re)built here. A later
    // re-upload of byte-identical content under a different `granularity` keeps
    // the originally-committed manifest/root — and *must*, because the ledger is
    // insert-only (ADR-0031 §2): the committed `original_root` for a
    // `(shard_id, content_hash)` cannot be rewritten to the different root a new
    // granularity would produce. Re-segmenting at a new granularity requires a
    // distinct record (new content), not a duplicate upload.
    // `None` unless this request actually built a snapshot — see
    // `CommitResult::redaction_format`, which documents what that means.
    let mut committed_format = None;
    if row.is_new {
        committed_format = build_snapshot_in_tx(
            &mut tx,
            prepared,
            &row.shard_id,
            &row.content_hash,
            &row.proof_id,
        )
        .await?;
    }

    tx.commit().await.map_err(|e| {
        tracing::error!("ingest_file commit tx: {e}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "Ingest failed.")
    })?;

    // ADR-0003 / ADR-0004: also commit the record into the parser-bound
    // BLAKE3 SMT, stamped with the resolved provenance triple. Runs AFTER the
    // Poseidon-snapshot commit so the row is durable before the secondary index
    // references it.
    //
    // ADR-0031 §2 (insert-only ledger): a *write-once conflict* on the
    // record-identity key (same shard/type/record_id/version already holds a
    // different content_hash) is a genuine, non-retryable client conflict —
    // surface it as 409. Every other (transient) parser-SMT failure stays soft:
    // it leaves `smt_committed = FALSE` as a queryable backfill target and does
    // not block this response.
    //
    // A re-upload of an incomplete row retries that commit: until the leaf
    // exists, the checkpoint producer defers the whole shard.
    if !row.smt_committed
        && commit_to_parser_smt(
            pool,
            &state.ingest_provenance,
            ParserLeafCommit {
                shard_id: &row.shard_id,
                record_type: &row.record_type,
                record_id: &row.record_id,
                version: row.version,
                content_hash: &row.content_hash,
                proof_id: &row.proof_id,
            },
        )
        .await
        .is_err()
    {
        return Err(err(
            StatusCode::CONFLICT,
            "Record identity already committed with different content; the ledger is \
             insert-only and refuses to overwrite a committed key (ADR-0031).",
        ));
    }

    let status = if row.is_new {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(CommitResult {
            proof_id: row.proof_id,
            content_hash: row.content_hash,
            record_id: row.record_id,
            shard_id: row.shard_id,
            deduplicated: !row.is_new,
            redaction_format: committed_format.map(|f| f.as_tag().to_string()),
            canonicalized_json: row.canonicalization.is_some(),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        extract::{FromRequest, Multipart, State},
        http::{header::CONTENT_TYPE, Request, StatusCode},
        Json,
    };
    use uuid::Uuid;

    use super::ingest_file;
    use crate::{
        api::middleware::auth::{AuthenticatedKey, RateLimit},
        state::AppState,
    };

    fn ingest_key() -> AuthenticatedKey {
        AuthenticatedKey {
            db_id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            legacy_scopes: vec!["ingest".to_owned()],
            scopes: vec!["ingest".to_owned()],
            name: "test".to_owned(),
            user_role: "user".to_owned(),
        }
    }

    async fn multipart_file(bytes: &[u8]) -> Multipart {
        let boundary = "olympus-ingest-test";
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test\"\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let request = Request::builder()
            .header(
                CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .expect("test request builds");
        Multipart::from_request(request, &())
            .await
            .expect("test multipart parses")
    }

    #[tokio::test]
    async fn busy_upload_is_rejected_without_polling_its_body() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        static TEST_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let occupied = TEST_SLOTS.try_acquire().expect("fixture occupies the slot");
        let polls = Arc::new(AtomicUsize::new(0));
        let body_polls = Arc::clone(&polls);
        let stream = futures_util::stream::once(async move {
            body_polls.fetch_add(1, Ordering::Relaxed);
            Ok::<_, std::convert::Infallible>(axum::body::Bytes::from_static(b"unused"))
        });
        let request = Request::builder()
            .header(CONTENT_TYPE, "multipart/form-data; boundary=olympus-test")
            .body(Body::from_stream(stream))
            .expect("test request builds");
        let multipart = Multipart::from_request(request, &())
            .await
            .expect("test multipart headers parse");
        let result = super::ingest_file_with_slots(
            AppState::new(None),
            ingest_key(),
            multipart,
            &TEST_SLOTS,
        )
        .await;
        let (status, Json(body)) = match result {
            Err(error) => error,
            Ok(_) => panic!("busy upload must be refused"),
        };
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body["detail"],
            "File upload capacity is full; retry shortly."
        );
        assert_eq!(polls.load(Ordering::Relaxed), 0);

        drop(occupied);
        let result = super::ingest_file_with_slots(
            AppState::new(None),
            ingest_key(),
            multipart_file(b"\xff").await,
            &TEST_SLOTS,
        )
        .await;
        let (status, Json(body)) = match result {
            Err(error) => error,
            Ok(_) => panic!("the test has no database"),
        };
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["detail"], "Database unavailable.");
        assert_eq!(TEST_SLOTS.available_permits(), 1);
    }

    #[tokio::test]
    async fn redactable_upload_returns_503_without_blind_secret_before_database_access() {
        let result = ingest_file(
            State(AppState::new(None)),
            ingest_key(),
            RateLimit,
            multipart_file(b"%PDF-1.7\n").await,
        )
        .await;

        let (status, Json(body)) = match result {
            Err(error) => error,
            Ok(_) => panic!("missing secret must fail closed"),
        };
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body["detail"],
            "OLYMPUS_REDACTION_BLIND_SECRET unavailable — cannot ingest object-redactable documents."
        );
    }

    #[test]
    fn json_is_declared_by_content_type_or_file_name_only() {
        use super::declares_json;
        assert!(declares_json(Some("application/json"), None));
        assert!(declares_json(Some("Application/JSON; charset=utf-8"), None));
        assert!(declares_json(Some("application/ld+json"), None));
        assert!(declares_json(None, Some("Record.JSON")));
        assert!(declares_json(
            Some("application/octet-stream"),
            Some("a.json")
        ));
        // Neither declares JSON: the bytes are never sniffed.
        assert!(!declares_json(None, None));
        assert!(!declares_json(Some("text/plain"), Some("a.txt")));
        assert!(!declares_json(
            Some("application/jsonl"),
            Some("a.json.txt")
        ));
    }

    #[test]
    fn declared_json_commits_its_canonical_form() {
        use super::canonicalize_declared_json;
        let spaced = br#"{ "b": 1,  "a": [true, null] }"#.to_vec();
        let reordered = br#"{"a":[true,null],"b":1}"#.to_vec();

        let (committed, meta) =
            canonicalize_declared_json(spaced.clone(), true, false).expect("valid");
        let (committed_again, _) =
            canonicalize_declared_json(reordered, true, false).expect("valid");
        assert_eq!(committed, br#"{"a":[true,null],"b":1}"#);
        // Two encodings of one value are one record.
        assert_eq!(committed, committed_again);

        let meta: serde_json::Value = serde_json::from_str(&meta.expect("metadata")).unwrap();
        assert_eq!(meta["scheme"], "olympus-canonical-json");
        assert_eq!(
            meta["source_content_hash"],
            blake3::hash(&spaced).to_hex().to_string(),
            "the raw upload's hash is recorded, not the canonical one"
        );
    }

    #[test]
    fn declared_json_content_hash_is_the_receipt_canonical_digest() {
        // ADR-0045 step 5 binds the leaf's value_hash to a canonicalization
        // receipt's canonical_digest. Pin that the ingest hash is that value,
        // and that for a non-canonical source it is not the raw-bytes hash
        // (the journal's content_hash), which this test would otherwise accept.
        let source = br#"{"z": 1.50, "a": "x"}"#;
        let (committed, _) =
            super::canonicalize_declared_json(source.to_vec(), true, false).expect("valid");
        let claim = olympus_crypto::canonical_proof::canonicalization_claim(source).unwrap();
        assert_eq!(*blake3::hash(&committed).as_bytes(), claim.canonical_digest);
        assert_ne!(*blake3::hash(&committed).as_bytes(), claim.content_hash);
    }

    #[test]
    fn undeclared_bytes_pass_through_untouched() {
        // Valid JSON, but not declared: committed raw with no metadata.
        let raw = b"{ \"b\": 1, \"a\": 2 }".to_vec();
        let (committed, meta) =
            super::canonicalize_declared_json(raw.clone(), false, false).unwrap();
        assert_eq!(committed, raw);
        assert!(meta.is_none());
    }

    #[test]
    fn declared_json_that_does_not_canonicalize_is_refused() {
        for (bad, why) in [
            (&b"{\"a\":1"[..], "truncated"),
            (&b"{\"a\":1,\"a\":2}"[..], "duplicate key"),
            (&b"\xff\xfe"[..], "not UTF-8"),
        ] {
            let (status, Json(body)) =
                super::canonicalize_declared_json(bad.to_vec(), true, false).expect_err(why);
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{why}");
            assert!(
                body["detail"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("File is declared JSON but does not canonicalize"),
                "{why}: {body}"
            );
        }
    }

    #[test]
    fn declared_json_over_the_canonicalization_cap_is_refused() {
        let big = vec![b' '; super::JSON_CANONICALIZE_MAX_BYTES + 1];
        let (status, _) =
            super::canonicalize_declared_json(big, true, false).expect_err("too large");
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn claimed_redaction_commits_raw_but_cap_applies_regardless_of_label() {
        // Slice 6 M1: only a claimed redaction whose original the caller
        // resolved may commit declared JSON raw/invalid; the cap is a
        // resource bound and applies even then.
        let invalid = b"{\"a\":1".to_vec();
        let (committed, meta) =
            super::canonicalize_declared_json(invalid.clone(), true, true).expect("redaction");
        assert_eq!(committed, invalid);
        assert!(meta.is_none());
        let big = vec![b' '; super::JSON_CANONICALIZE_MAX_BYTES + 1];
        let (status, _) =
            super::canonicalize_declared_json(big, true, true).expect_err("cap regardless");
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn ledger_entry_hash_binds_original_hash_and_canonicalization() {
        // Slice 6 M1 PoC: mutating original_hash left the V2 entry hash
        // unchanged. Every provenance label must move the V3 hash, and
        // absent must not alias present-but-empty.
        let base = super::ledger_entry_hash(
            "files",
            "alice",
            "file",
            1,
            &"aa".repeat(32),
            "proof",
            None,
            None,
        );
        let with_original = super::ledger_entry_hash(
            "files",
            "redaction",
            "redaction",
            1,
            &"aa".repeat(32),
            "proof",
            Some(&"00".repeat(31)),
            None,
        );
        let mutated_original = super::ledger_entry_hash(
            "files",
            "redaction",
            "redaction",
            1,
            &"aa".repeat(32),
            "proof",
            Some(&"ff".repeat(32)),
            None,
        );
        let empty_original = super::ledger_entry_hash(
            "files",
            "alice",
            "file",
            1,
            &"aa".repeat(32),
            "proof",
            Some(""),
            None,
        );
        let with_canonicalization = super::ledger_entry_hash(
            "files",
            "alice",
            "file",
            1,
            &"aa".repeat(32),
            "proof",
            None,
            Some("{}"),
        );
        assert_ne!(with_original, mutated_original);
        assert_ne!(base, empty_original);
        assert_ne!(base, with_canonicalization);
    }

    #[test]
    fn dedup_identity_mismatch_names_the_diverging_field() {
        // Slice 6 M2 PoC shapes: bob/v2/declared-JSON and carol/v3/redaction
        // re-uploads of alice/v1/text content must not deduplicate.
        let stored = ("alice", 1, "file", None, false);
        let check = |r: (&str, i32, &str, Option<&str>, bool)| {
            super::dedup_identity_mismatch(
                stored.0, stored.1, stored.2, stored.3, stored.4, r.0, r.1, r.2, r.3, r.4,
            )
        };
        assert_eq!(check(("alice", 1, "file", None, false)), None);
        assert_eq!(check(("bob", 2, "file", None, true)), Some("record_id"));
        assert_eq!(check(("alice", 2, "file", None, false)), Some("version"));
        assert_eq!(
            check(("alice", 1, "redaction", Some("ab"), false)),
            Some("record_type")
        );
        assert_eq!(
            check(("alice", 1, "file", Some("ab"), false)),
            Some("original_hash")
        );
        assert_eq!(
            check(("alice", 1, "file", None, true)),
            Some("canonicalization")
        );
    }

    #[test]
    fn only_redaction_capable_formats_require_the_blind_secret() {
        assert!(super::requires_redaction_blind_secret(b"%PDF-1.7\n"));
        assert!(super::requires_redaction_blind_secret(
            b"line one\nline two\n"
        ));
        assert!(!super::requires_redaction_blind_secret(
            b"\x89PNG\r\n\x1a\n"
        ));
    }
}
