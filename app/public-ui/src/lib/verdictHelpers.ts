import type {
  HashVerificationResponse,
  ProofVerificationResponse,
  Verdict,
  VerdictDetail,
} from "./types";

/**
 * The receipt-only verdict, shown until POST /ingest/proofs/verify answers.
 * A receipt proves nothing on its own (nothing in it is signed), so it is
 * never "verified" and never "failed": the server's status decides that.
 * It does prove the server holds the record, so the baseline is "pending"
 * (committed, awaiting the checkpoint verdict) — never "unknown", which is
 * reserved for hashes the ledger does not contain at all.
 */
export function hashVerificationToVerdict(resp: HashVerificationResponse): {
  verdict: Verdict;
  details: VerdictDetail[];
} {
  return {
    verdict: "pending",
    details: [
      { key: "Content Hash", value: resp.content_hash, status: "ok", copyable: true },
      { key: "Proof ID", value: resp.proof_id, status: "neutral", copyable: true },
      { key: "Record ID", value: resp.record_id, status: "neutral", copyable: true },
      { key: "Shard ID", value: resp.shard_id, status: "neutral" },
      ...(resp.snapshot_root
        ? [
            {
              key: "Snapshot Root at Ingest",
              value: resp.snapshot_root,
              status: "neutral" as const,
              copyable: true,
            },
          ]
        : []),
      ...(resp.snapshot_index !== null && resp.snapshot_size !== null
        ? [
            {
              key: "Snapshot Position",
              value: `${resp.snapshot_index} of ${resp.snapshot_size}`,
              status: "neutral" as const,
            },
          ]
        : []),
      {
        key: "Ledger Entry Hash",
        value: resp.ledger_entry_hash,
        status: "neutral",
        copyable: true,
      },
      {
        key: "Committed",
        value: new Date(resp.timestamp).toLocaleString(),
        status: "neutral",
      },
    ],
  };
}

export function proofVerificationToVerdict(resp: ProofVerificationResponse): {
  verdict: Verdict;
  details: VerdictDetail[];
} {
  // Authoritative state is `status`. `pending` is NOT a rejection — the
  // record is in the ledger, the snapshot just isn't anchored yet.
  // `pending` (record exists, no checkpoint covers it yet) and `unknown`
  // (not in ledger at all) are distinct verdicts: a first user who just
  // committed must be able to tell "committed, awaiting checkpoint" from
  // "this hash was never committed". Neither is a pass.
  const verdict: Verdict =
    resp.status === "verified"
      ? "verified"
      : resp.status === "invalid"
        ? "failed"
        : resp.status === "pending"
          ? "pending"
          : "unknown";
  const snapshotStatusLabel: Record<
    ProofVerificationResponse["status"],
    { value: string; status: VerdictDetail["status"] }
  > = {
    verified: { value: "Verified (path + checkpoint signature)", status: "ok" },
    pending: { value: "Pending (no checkpoint covers it yet)", status: "warn" },
    invalid: { value: "Invalid (snapshot failed verification)", status: "err" },
    unknown: { value: "Unknown (not in ledger)", status: "err" },
  };
  return {
    verdict,
    details: [
      { key: "Content Hash", value: resp.content_hash, status: "neutral", copyable: true },
      {
        key: "Snapshot Status",
        value: snapshotStatusLabel[resp.status].value,
        status: snapshotStatusLabel[resp.status].status,
      },
      { key: "Detail", value: resp.detail, status: "neutral" },
      ...(resp.status === "pending" && resp.checkpoint_production_enabled === false
        ? [
            {
              key: "Checkpoint Production",
              value:
                resp.checkpoint_disabled_reason ??
                "DISABLED — this record will stay pending until checkpoint production is provisioned",
              status: "err" as const,
            },
          ]
        : resp.status === "pending" && resp.checkpoint_interval_secs
          ? [
              {
                key: "Checkpoint Cadence",
                value: `next attempt within ~${Math.max(1, Math.round(resp.checkpoint_interval_secs / 60))} min; publication can take longer`,
                status: "warn" as const,
              },
            ]
          : []),
      ...(resp.snapshot_root
        ? [
            {
              key: "Snapshot Root",
              value: resp.snapshot_root,
              status: "neutral" as const,
              copyable: true,
            },
          ]
        : []),
      {
        key: "Known to Server",
        value: resp.known_to_server ? "Yes" : "No",
        status: resp.known_to_server ? "ok" : "warn",
      },
    ],
  };
}
