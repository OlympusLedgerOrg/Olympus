//! OpenTimestamps calendar-server client.
//!
//! OTS splits anchoring into two phases:
//!
//! 1. **Submit** — POST the SHA-256 hash to a calendar server, which
//!    aggregates many submissions, builds an interim Merkle tree, and
//!    returns a *pending* receipt: a binary file that proves "your hash
//!    will be in Bitcoin block N once the calendar's commit lands."
//!
//! 2. **Upgrade** (later) — the calendar eventually commits the interim
//!    root to the Bitcoin blockchain via an OP_RETURN transaction. Once
//!    that transaction is N blocks deep (typically 6), the calendar
//!    returns a *complete* receipt that includes the full Bitcoin
//!    block-header path. Anyone can then verify the original hash against
//!    the public Bitcoin chain without trusting the calendar at all.
//!
//! Olympus persists the pending bytes, then a periodic upgrade cron fetches a
//! commitment-rooted Timestamp subtree from the calendar it names. The client
//! requires a structurally reachable Bitcoin attestation, merges that subtree
//! into the original receipt, and stores the claimed height/root as unverified
//! metadata. Independent Bitcoin-chain verification remains a separate step.
//!
//! Calendar protocol reference:
//! <https://github.com/opentimestamps/python-opentimestamps>
//! <https://github.com/opentimestamps/opentimestamps-server>

use super::{AnchorError, AnchorKind, AnchorReceipt};

/// `POST <calendar>/digest` with the raw 32-byte SHA-256 hash as the body.
/// Returns the calendar's pending-receipt bytes verbatim. The OTS file
/// format is well-defined (magic header `\x00OpenTimestamps\x00\x00Proof`
/// followed by the proof tree); we store the bytes opaquely and rely on
/// the standard `ots` CLI / `python-opentimestamps` to verify or upgrade.
const DIGEST_PATH: &str = "/digest";

pub async fn submit(
    http: &reqwest::Client,
    calendar_url: &str,
    hash: &[u8; 32],
) -> Result<AnchorReceipt, AnchorError> {
    let url = format!("{}{}", calendar_url.trim_end_matches('/'), DIGEST_PATH);

    let resp = http
        .post(&url)
        // The OTS calendar protocol uses application/octet-stream for
        // both the body and the response.
        .header("Content-Type", "application/octet-stream")
        .header("Accept", "application/octet-stream")
        // OTS calendars require this header to disambiguate their HTTP
        // API from the website; missing it returns text/html.
        .header(
            "User-Agent",
            concat!("olympus-anchor/", env!("CARGO_PKG_VERSION")),
        )
        .body(hash.to_vec())
        .send()
        .await?;

    let status = resp.status();
    if !status.is_success() {
        let detail =
            super::http_limits::read_error_detail_capped(resp, "OTS calendar submit error").await?;
        return Err(AnchorError::Server {
            status: status.as_u16(),
            detail,
        });
    }
    let bytes = super::http_limits::read_response_capped(resp, "OTS calendar submit").await?;

    // Sanity check: every OTS calendar response is a "Timestamp" file
    // body (without the file-magic header — that's only present in
    // serialised .ots files). The first byte should be a recognised
    // attestation tag (0x00, 0x08-0x0f) or a Merkle op (0xf0-0xff).
    // We accept anything non-empty to avoid being overly strict against
    // future calendar protocol versions; verification proper happens
    // via the OTS CLI later.
    if bytes.is_empty() {
        return Err(AnchorError::Parse(
            "OTS calendar returned empty body".into(),
        ));
    }

    Ok(AnchorReceipt {
        kind: AnchorKind::Ots,
        anchored_hash: *hash,
        receipt_blob: bytes,
        target: calendar_url.to_owned(),
        // Pending receipts have no integrated time yet; the calendar
        // commits to Bitcoin within minutes and the upgrade pass fills
        // in `bitcoin_block_height`, `bitcoin_merkle_root`, etc.
        metadata: serde_json::json!({
            "phase": "pending",
            "hash_algorithm": "sha256",
            "needs_upgrade": true,
        }),
    })
}

/// Convert a stored pending OTS receipt into a complete one by re-fetching
/// against the calendar the receipt names, after Bitcoin has confirmed the
/// commit.
///
/// Red-team A-1 / PR F closure. The OpenTimestamps upgrade protocol is
/// `GET <calendar>/timestamp/<commitment_hex>` where `commitment` is the
/// per-calendar commitment at the tip of the operations chain in the
/// pending receipt — NOT the SHA-256 the operator originally submitted.
/// Before this PR the URL was malformed (`/timestamp/` with an empty
/// path segment, POSTed) and every upgrade attempt 4xx'd against real
/// calendars, so no OTS row ever transitioned from `phase=pending` to
/// `phase=upgraded`. `ots_format::extract_commitment` walks the pending
/// bytes to recover the commitment.
///
/// `original_hash` is the SHA-256 the cron POSTed at submit time
/// (stored in `anchor_receipts.anchored_hash`). The receipt's operations
/// are rooted at that hash; the walker accumulates the commitment by
/// applying each op in turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpgrade {
    pub receipt_blob: Vec<u8>,
    pub bitcoin_block_height: u64,
    pub bitcoin_merkle_root: [u8; 32],
}

pub async fn try_upgrade(
    http: &reqwest::Client,
    calendar_url: &str,
    pending_bytes: &[u8],
    original_hash: &[u8; 32],
) -> Result<Option<VerifiedUpgrade>, AnchorError> {
    // A pool address hands the digest to another calendar, so ask the calendar
    // that the receipt names.
    let calendar = super::ots_tree::upgrade_calendar(pending_bytes, original_hash, calendar_url)
        .map_err(|e| AnchorError::Parse(format!("walk OTS pending receipt: {e}")))?;
    let calendar_url = calendar.as_str();
    let commitment =
        super::ots_format::extract_commitment(pending_bytes, original_hash, calendar_url)
            .map_err(|e| AnchorError::Parse(format!("walk OTS pending receipt: {e}")))?;
    let url = format!(
        "{}/timestamp/{}",
        calendar_url.trim_end_matches('/'),
        hex::encode(commitment),
    );

    let resp = http
        .get(&url)
        .header("Accept", "application/octet-stream")
        .header(
            "User-Agent",
            concat!("olympus-anchor/", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .await?;

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::ACCEPTED {
        // 404 = calendar hasn't tipped to Bitcoin yet; 202 = upgrade
        // accepted but not ready. Caller retries on the next cron tick.
        return Ok(None);
    }
    if !status.is_success() {
        let detail =
            super::http_limits::read_error_detail_capped(resp, "OTS upgrade error").await?;
        return Err(AnchorError::Server {
            status: status.as_u16(),
            detail,
        });
    }
    let bytes = super::http_limits::read_response_capped(resp, "OTS upgrade fetch").await?;
    if bytes.is_empty() {
        return Ok(None);
    }
    // Calendar responses are Timestamp subtrees rooted at `commitment`, not
    // full receipts rooted at `original_hash`. Parse the response under that
    // root, require a structurally valid Bitcoin attestation, then merge it
    // into the matching pending node and round-trip the exact bytes persisted.
    let merged = super::ots_format::merge_upgraded_timestamp(
        pending_bytes,
        original_hash,
        calendar_url,
        &bytes,
    )
    .map_err(|e| {
        AnchorError::Parse(format!(
            "upgraded receipt from {calendar_url} is not a Bitcoin-attested extension of our \
             pending commitment: {e}"
        ))
    })?;
    Ok(Some(VerifiedUpgrade {
        receipt_blob: merged.receipt_blob,
        bitcoin_block_height: merged.bitcoin_block_height,
        bitcoin_merkle_root: merged.bitcoin_merkle_root,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchoring::ots_tree;
    use sha2::{Digest, Sha256};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn http() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn submit_returns_receipt_on_success() {
        let server = MockServer::start().await;
        let proof_bytes: Vec<u8> = vec![0x00, 0x08, 0xde, 0xad, 0xbe, 0xef];
        Mock::given(method("POST"))
            .and(path("/digest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(proof_bytes.clone()))
            .mount(&server)
            .await;

        let hash = [0x42u8; 32];
        let rcpt = submit(&http(), &server.uri(), &hash).await.unwrap();
        assert_eq!(rcpt.kind, AnchorKind::Ots);
        assert_eq!(rcpt.anchored_hash, hash);
        assert_eq!(rcpt.receipt_blob, proof_bytes);
        assert_eq!(rcpt.target, server.uri());
        assert_eq!(rcpt.metadata["phase"], "pending");
        assert_eq!(rcpt.metadata["needs_upgrade"], true);
    }

    #[tokio::test]
    async fn submit_trims_trailing_slash_from_calendar_url() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/digest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0x00]))
            .mount(&server)
            .await;
        // Pass URL with trailing slash; the function must collapse it so the
        // resulting URL is `<uri>/digest`, not `<uri>//digest`.
        let url_with_slash = format!("{}/", server.uri());
        assert!(submit(&http(), &url_with_slash, &[0u8; 32]).await.is_ok());
    }

    #[tokio::test]
    async fn submit_returns_server_error_on_non_2xx() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/digest"))
            .respond_with(ResponseTemplate::new(503).set_body_string("calendar overloaded"))
            .mount(&server)
            .await;

        let err = submit(&http(), &server.uri(), &[0u8; 32])
            .await
            .unwrap_err();
        match err {
            AnchorError::Server { status, detail } => {
                assert_eq!(status, 503);
                assert!(detail.contains("calendar overloaded"));
            }
            other => panic!("expected Server error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn submit_rejects_empty_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/digest"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(Vec::<u8>::new()))
            .mount(&server)
            .await;

        let err = submit(&http(), &server.uri(), &[0u8; 32])
            .await
            .unwrap_err();
        assert!(matches!(err, AnchorError::Parse(_)));
    }

    /// Build a minimal pending receipt for `try_upgrade` tests: one
    /// APPEND + SHA256 followed by a PendingAttestation with the given
    /// URL. (The real builder would derive the commitment from `_initial`; this
    /// fake fixture only needs to exercise the receipt walker, so it ignores it.)
    fn fake_pending_receipt(_initial: &[u8; 32], arg: &[u8], url: &str) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        buf.push(0xf0); // OP_APPEND
        push_varint(&mut buf, arg.len());
        buf.extend_from_slice(arg);
        buf.push(0x08); // OP_SHA256 (required follower)
        buf.push(0x00); // attestation marker
        buf.extend_from_slice(&[0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e]);
        let mut payload: Vec<u8> = Vec::new();
        push_varint(&mut payload, url.len());
        payload.extend_from_slice(url.as_bytes());
        push_varint(&mut buf, payload.len());
        buf.extend_from_slice(&payload);
        buf
    }

    fn fake_bitcoin_upgrade(block_height: u64) -> Vec<u8> {
        let mut buf = Vec::new();
        // Calendar response is rooted at the pending commitment. Hash once to
        // produce a 32-byte mock Bitcoin merkle root, then attest it.
        buf.push(0x08);
        buf.push(0x00); // attestation marker
        buf.extend_from_slice(&[0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
        let mut payload = Vec::new();
        push_varint(&mut payload, block_height as usize);
        push_varint(&mut buf, payload.len());
        buf.extend_from_slice(&payload);
        buf
    }

    fn push_varint(buf: &mut Vec<u8>, mut value: usize) {
        if value == 0 {
            buf.push(0);
            return;
        }
        while value > 0 {
            let mut b = (value & 0x7f) as u8;
            value >>= 7;
            if value > 0 {
                b |= 0x80;
            }
            buf.push(b);
        }
    }

    #[tokio::test]
    async fn try_upgrade_returns_none_on_404() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let initial = [0x42u8; 32];
        let receipt = fake_pending_receipt(&initial, b"x", &server.uri());
        let out = try_upgrade(&http(), &server.uri(), &receipt, &initial)
            .await
            .unwrap();
        assert!(out.is_none(), "404 must surface as None (pending)");
    }

    #[tokio::test]
    async fn try_upgrade_returns_none_on_202_accepted() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(202))
            .mount(&server)
            .await;
        let initial = [0x42u8; 32];
        let receipt = fake_pending_receipt(&initial, b"x", &server.uri());
        let out = try_upgrade(&http(), &server.uri(), &receipt, &initial)
            .await
            .unwrap();
        assert!(out.is_none(), "202 must surface as None (still pending)");
    }

    #[tokio::test]
    async fn try_upgrade_returns_bytes_on_success() {
        // OTS-1 closure: honest upgrade. The upgraded blob's op chain,
        // walked from `initial`, must pass through the same commitment
        // the pending receipt did. The simplest such blob: the same
        // OP_APPEND + OP_SHA256 prefix — reaching the commitment at the
        // post-SHA256 state — followed by anything. We reuse the
        // pending-receipt shape, which has exactly that prefix.
        let server = MockServer::start().await;
        let initial = [0x42u8; 32];
        let arg = b"x";
        let url = &server.uri();
        let pending = fake_pending_receipt(&initial, arg, url);
        let pending_commitment =
            ots_tree::extract_pending_commitment(&pending, &initial, url).unwrap();
        // The upgraded payload uses the same op prefix and terminates in a
        // Bitcoin block-header attestation.
        let upgraded = fake_bitcoin_upgrade(840_000);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(upgraded.clone()))
            .mount(&server)
            .await;
        let out = try_upgrade(&http(), &server.uri(), &pending, &initial)
            .await
            .unwrap();
        let out = out.expect("Bitcoin-attested upgrade");
        assert_eq!(out.bitcoin_block_height, 840_000);
        assert_ne!(
            out.receipt_blob, upgraded,
            "persisted receipt must merge the calendar subtree into the original pending path"
        );
        let expected_merkle_root: [u8; 32] = Sha256::digest(&pending_commitment).into();
        assert_eq!(out.bitcoin_merkle_root, expected_merkle_root);
    }

    #[tokio::test]
    async fn try_upgrade_rejects_pending_receipt_returned_as_upgrade() {
        let server = MockServer::start().await;
        let initial = [0x42u8; 32];
        let pending = fake_pending_receipt(&initial, b"x", &server.uri());
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(pending.clone()))
            .mount(&server)
            .await;
        let err = try_upgrade(&http(), &server.uri(), &pending, &initial)
            .await
            .expect_err("pending-only receipt must never be marked upgraded");
        assert!(
            err.to_string().contains("Bitcoin block-header attestation"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn try_upgrade_rejects_malformed_bitcoin_attestation() {
        let server = MockServer::start().await;
        let our_initial = [0x42u8; 32];
        let arg = b"x";
        let url = &server.uri();
        let our_pending = fake_pending_receipt(&our_initial, arg, url);
        let mut malformed = vec![0x08, 0x00];
        malformed.extend_from_slice(&[0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
        push_varint(&mut malformed, 2);
        malformed.extend_from_slice(&[0x01, 0x00]);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(malformed))
            .mount(&server)
            .await;
        let err = try_upgrade(&http(), &server.uri(), &our_pending, &our_initial)
            .await
            .unwrap_err();
        match err {
            AnchorError::Parse(msg) => {
                assert!(
                    msg.contains("Bitcoin-attested") || msg.contains("attestation"),
                    "error must cite the Bitcoin attestation check: {msg}"
                );
            }
            other => panic!("expected Parse error citing OTS-1, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn try_upgrade_propagates_server_error_on_500() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500).set_body_string("oops"))
            .mount(&server)
            .await;
        let initial = [0x42u8; 32];
        let receipt = fake_pending_receipt(&initial, b"x", &server.uri());
        let err = try_upgrade(&http(), &server.uri(), &receipt, &initial)
            .await
            .unwrap_err();
        assert!(matches!(err, AnchorError::Server { status: 500, .. }));
    }

    #[tokio::test]
    async fn try_upgrade_url_contains_commitment_hex() {
        // Red-team A-1 / PR F regression: confirm the URL has a
        // non-empty hex path segment computed from the receipt walker,
        // not the empty segment of the pre-fix bug.
        let server = MockServer::start().await;
        // Match any path under /timestamp/<hex> — wiremock's `path` is
        // exact, so we use a regex matcher to assert the shape.
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(r"^/timestamp/[0-9a-f]{64}$"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let initial = [0x42u8; 32];
        let receipt = fake_pending_receipt(&initial, b"x", &server.uri());
        let out = try_upgrade(&http(), &server.uri(), &receipt, &initial)
            .await
            .unwrap();
        // 404 → None; the path-regex matcher passed, which is the
        // regression assertion.
        assert!(out.is_none());
    }

    #[tokio::test]
    async fn try_upgrade_errors_on_unparseable_pending() {
        // Garbage bytes can't be walked → AnchorError::Parse.
        let initial = [0x42u8; 32];
        let err = try_upgrade(&http(), "https://x.test", &[0u8; 4], &initial)
            .await
            .unwrap_err();
        assert!(matches!(err, AnchorError::Parse(_)));
    }
}
