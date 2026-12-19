// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** The path from a ledger record to public evidence, as far as this node can tell. */
import { RECEIPTS_READ, type AnchorReceipt, type LatestCheckpoint } from "../../lib/api";
import {
  current,
  currentReceipts,
  deriveCoverage,
  receiptStage,
  type ConsoleSnapshot,
  type ReceiptStage,
} from "../../lib/nodeConsole";
import { count } from "./format";

export type Tone = "ok" | "warn" | "err" | "neutral";
export interface Stage {
  title: string;
  label: string;
  note: string;
  tone: Tone;
}

/** Weakest first. */
const STAGES: ReceiptStage[] = ["pending", "stored", "attested", "verified"];

export const RECEIPT_LABEL: Record<ReceiptStage, { label: string; tone: Tone }> = {
  pending: { label: "Pending in Bitcoin", tone: "warn" },
  stored: { label: "Receipt stored", tone: "neutral" },
  attested: { label: "In Bitcoin, header unchecked", tone: "neutral" },
  verified: { label: "Verified in Bitcoin", tone: "ok" },
};

/** The strongest receipt for one checkpoint, or `null` when none was found. */
export function bestReceipt(
  checkpoint: LatestCheckpoint,
  receipts: AnchorReceipt[],
): ReceiptStage | null {
  const ranks = receipts
    .filter((r) => r.checkpoint_id === checkpoint.checkpointId)
    .map((r) => STAGES.indexOf(receiptStage(r)));
  return ranks.length > 0 ? STAGES[Math.max(...ranks)] : null;
}

const unknown = (title: string, note: string): Stage => ({
  title,
  label: "Unknown now",
  note,
  tone: "warn",
});

function checkpointStage(s: ConsoleSnapshot): Stage {
  const title = "Signed checkpoint";
  const coverage = deriveCoverage(s);
  if (!coverage) return unknown(title, "Not every shard has a current reading.");
  if (coverage.records === 0) {
    return { title, label: "Nothing to sign", note: "The ledger has no records.", tone: "neutral" };
  }
  if (coverage.waiting > 0) {
    return {
      title,
      label: `About ${count(coverage.waiting)} waiting`,
      note: `Checkpoints cover ${count(coverage.covered)} of ${count(coverage.records)} records, counted separately.`,
      tone: "warn",
    };
  }
  return {
    title,
    label: "No backlog seen",
    note: "Estimated: records and checkpoint sizes are counted separately. This node checked its own signatures; others should check them with a key obtained elsewhere.",
    tone: "ok",
  };
}

function timestampStage(s: ConsoleSnapshot): Stage {
  const title = "External timestamp";
  const receipts = current(s.anchors);
  // Every registered shard, not only those read: past the cap the rest are unknown.
  const feeds = current(s.shards)?.map((x) => current(s.checkpoints[x.shard_id]));
  if (!receipts || !feeds || feeds.includes(undefined)) {
    return unknown(title, "Receipts, or some shard's checkpoint, have no current reading.");
  }
  const tips = feeds.filter((c): c is LatestCheckpoint => Boolean(c));
  if (tips.length === 0) {
    return {
      title,
      label: "Nothing to timestamp",
      note: "No signed checkpoint exists yet.",
      tone: "neutral",
    };
  }
  const newest = currentReceipts(receipts);
  const stages = tips.map((tip) => bestReceipt(tip, newest));
  if (stages.includes(null)) {
    return {
      title,
      label: "No receipt found",
      note: `At least one shard's newest checkpoint has none in the latest ${count(RECEIPTS_READ)} receipts. Timestamp services are optional.`,
      tone: "warn",
    };
  }
  const weakest = STAGES[Math.min(...stages.map((x) => STAGES.indexOf(x as ReceiptStage)))];
  const notes: Record<ReceiptStage, string> = {
    pending: "Submitted. Bitcoin confirmation usually takes a few hours.",
    stored: "The service's receipt is saved. Check it offline before relying on it.",
    attested: "The proof names a Bitcoin block that this node has not checked.",
    verified: "Matched a Bitcoin block header the operator pinned.",
  };
  return { title, ...RECEIPT_LABEL[weakest], note: notes[weakest] };
}

export function deriveStages(s: ConsoleSnapshot): Stage[] {
  const smt = current(s.smt);
  return [
    smt
      ? {
          title: "Ledger record",
          label: `${count(smt.leaf_count)} recorded`,
          note: "Committed records cannot be changed or removed.",
          tone: smt.leaf_count > 0 ? "ok" : "neutral",
        }
      : unknown("Ledger record", "The state tree has no current reading."),
    checkpointStage(s),
    timestampStage(s),
    {
      title: "Public archive",
      label: "Not tracked here",
      note: "A valid receipt does not mean an archive accepted the entry.",
      tone: "neutral",
    },
  ];
}
