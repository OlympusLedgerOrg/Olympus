// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** The path from a ledger record to public evidence, as far as this node can tell. */
import { RECEIPTS_READ, type AnchorReceipt, type LatestCheckpoint } from "../../lib/api";
import {
  current,
  currentReceipts,
  deriveCoverage,
  parseUtc,
  receiptStage,
  type ConsoleSnapshot,
  type ReceiptStage,
} from "../../lib/nodeConsole";
import { age, count, elapsed, plural } from "./format";

/** Every tone is drawn with an icon and a word as well as a colour (godmode.css). */
export type Tone = "ok" | "warn" | "err" | "info" | "neutral";
export interface Stage {
  title: string;
  /** What reaching this stage means, whatever this node can see of it. */
  meaning: string;
  label: string;
  note: string;
  tone: Tone;
  /** No current reading, which is not the same as pending. */
  unread?: true;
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
  const own = receipts.filter((r) => r.checkpoint_id === checkpoint.checkpointId);
  return own.length > 0 ? strongest(own) : null;
}

/** The strongest claim among at least one receipt. */
export const strongest = (receipts: AnchorReceipt[]): ReceiptStage =>
  STAGES[
    Math.max(
      ...receipts.map((r) => STAGES.indexOf(r.anchor_kind === "ots" ? receiptStage(r) : "stored")),
    )
  ];

const MEANING = {
  committed: "Written to this node's ledger.",
  checkpoint: "This node signed a shard root that covers it.",
  timestamp: "A timestamp service holds a receipt for that checkpoint.",
  archive: "An independent archive accepted the entry.",
} as const;

const unknown = (title: string, meaning: string, note: string): Stage => ({
  title,
  meaning,
  label: "Unknown now",
  note,
  tone: "warn",
  unread: true,
});

function checkpointStage(s: ConsoleSnapshot): Stage {
  const title = "Signed checkpoint";
  const meaning = MEANING.checkpoint;
  const coverage = deriveCoverage(s);
  if (!coverage) return unknown(title, meaning, "Not every shard has a current reading.");
  if (coverage.records === 0) {
    return {
      title,
      meaning,
      label: "Nothing to sign",
      note: "The ledger has no records.",
      tone: "neutral",
    };
  }
  if (coverage.waiting > 0) {
    return {
      title,
      meaning,
      label: `About ${count(coverage.waiting)} waiting`,
      note: `Checkpoints cover ${count(coverage.covered)} of ${count(coverage.records)} records, counted separately.`,
      tone: "warn",
    };
  }
  return {
    title,
    meaning,
    label: "No backlog seen",
    note: "Estimated: records and checkpoint sizes are counted separately. This node checked its own signatures; others should check them with a key obtained elsewhere.",
    tone: "ok",
  };
}

/** RFC 3161 is a separate receipt, never a Bitcoin stage or verification verdict. */
function rfc3161Status(s: ConsoleSnapshot): string {
  const receipts = current(s.anchors);
  const feeds = current(s.shards)?.map((x) => current(s.checkpoints[x.shard_id]));
  if (!receipts || !feeds || feeds.includes(undefined)) return "RFC 3161: status unknown.";
  const tips = feeds.filter((c): c is LatestCheckpoint => Boolean(c));
  if (tips.length === 0) return "RFC 3161: no signed checkpoint yet.";
  const covered = tips.filter((tip) =>
    receipts.some((r) => r.anchor_kind === "rfc3161" && r.checkpoint_id === tip.checkpointId),
  ).length;
  if (covered === 0) {
    return `RFC 3161: no receipt found in the latest ${count(RECEIPTS_READ)} receipts.`;
  }
  const stored =
    tips.length === 1
      ? "RFC 3161: receipt stored."
      : `RFC 3161: receipts stored for ${count(covered)} of ${count(tips.length)} signed checkpoint tips.`;
  return `${stored} Check offline before relying on these receipts.`;
}

function timestampStage(s: ConsoleSnapshot): Stage {
  const title = "Externally timestamped";
  const meaning = MEANING.timestamp;
  const receipts = current(s.anchors);
  // Every registered shard, not only those read: past the cap the rest are unknown.
  const feeds = current(s.shards)?.map((x) => current(s.checkpoints[x.shard_id]));
  if (!receipts || !feeds || feeds.includes(undefined)) {
    return unknown(
      title,
      meaning,
      `Receipts, or some shard's checkpoint, have no current reading. ${rfc3161Status(s)}`,
    );
  }
  const tips = feeds.filter((c): c is LatestCheckpoint => Boolean(c));
  if (tips.length === 0) {
    return {
      title,
      meaning,
      label: "Nothing to timestamp",
      note: `No signed checkpoint exists yet. ${rfc3161Status(s)}`,
      tone: "neutral",
    };
  }
  const newest = currentReceipts(receipts);
  const stages = tips.map((tip) => bestReceipt(tip, newest));
  if (stages.includes(null)) {
    return {
      title,
      meaning,
      label: "No receipt found",
      note: `At least one shard's newest checkpoint has none in the latest ${count(RECEIPTS_READ)} receipts. Timestamp services are optional. ${rfc3161Status(s)}`,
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
  return {
    title,
    meaning,
    ...RECEIPT_LABEL[weakest],
    note: `${notes[weakest]} ${rfc3161Status(s)}`,
  };
}

export interface Summary {
  /** What is committed and signed. */
  ledger: string;
  /** What Bitcoin says about it; absent when nothing is signed yet. */
  bitcoin?: string;
  /** An RFC 3161 receipt can coexist with any Bitcoin state. */
  rfc3161?: string;
  tone: Tone;
}

/** How far the newest checkpoint of the least advanced shard has got in Bitcoin. */
function bitcoinStage(s: ConsoleSnapshot): ReceiptStage | "none" | null {
  const receipts = current(s.anchors);
  const tips = current(s.shards)
    ?.map((x) => current(s.checkpoints[x.shard_id]))
    .filter((c) => c !== null);
  if (!receipts || !tips || tips.length === 0) return null;
  const newest = currentReceipts(receipts);
  // Only OpenTimestamps receipts reach Bitcoin, so a stronger-looking receipt
  // from another service must not hide a pending one.
  const order = ["none", "stored", "pending", "attested", "verified"] as const;
  let weakest = order.length - 1;
  for (const tip of tips) {
    if (!tip) return null;
    const own = newest.filter((r) => r.checkpoint_id === tip.checkpointId);
    const calendars = own.filter((r) => r.anchor_kind === "ots");
    const stage = calendars.length > 0 ? strongest(calendars) : own.length > 0 ? "stored" : "none";
    weakest = Math.min(weakest, order.indexOf(stage));
  }
  return order[weakest];
}

/** The whole page in one or two sentences, from current readings only. */
export function deriveSummary(s: ConsoleSnapshot): Summary {
  const smt = current(s.smt);
  if (!smt) return { ledger: "The ledger has no current reading.", tone: "warn" };
  const n = smt.leaf_count;
  if (n === 0) return { ledger: "No record is committed yet.", tone: "neutral" };
  const [your, are] = n === 1 ? ["Your record", "is"] : [`Your ${plural(n, "record")}`, "are"];
  const coverage = deriveCoverage(s);
  if (!coverage) {
    return {
      ledger: `${your} ${are} committed. Whether a checkpoint covers every record is unknown.`,
      tone: "warn",
    };
  }
  if (coverage.waiting > 0) {
    return {
      ledger:
        n === 1
          ? "Your record is committed, but not signed yet."
          : `${your} ${are} committed. About ${count(coverage.waiting)} ${coverage.waiting === 1 ? "is" : "are"} not signed yet.`,
      tone: "warn",
    };
  }
  // Across shards the count is an estimate (see deriveCoverage), so it claims less.
  const ledger =
    current(s.shards)?.length === 1
      ? `${your} ${are} committed and signed.`
      : `${your} ${are} committed, with no signing backlog seen.`;
  const stage = bitcoinStage(s);
  const bitcoin: Record<ReceiptStage | "none", string> = {
    none: "No timestamp receipt found.",
    stored: "A timestamp receipt is stored, but none is from Bitcoin.",
    pending: "Bitcoin timestamp still pending.",
    attested: "The Bitcoin proof names a block this node has not checked.",
    verified: "Bitcoin timestamp verified.",
  };
  return {
    ledger,
    bitcoin: stage ? bitcoin[stage] : "Timestamp status unknown.",
    rfc3161: rfc3161Status(s),
    tone: stage === "verified" ? "ok" : "warn",
  };
}

/** Submission time of the longest-waiting Bitcoin timestamp, or `null` when none waits. */
export function oldestPending(receipts: AnchorReceipt[]): number | null {
  const times = currentReceipts(receipts)
    .filter((r) => receiptStage(r) === "pending")
    .map((r) => parseUtc(r.submitted_at));
  return times.length > 0 ? Math.min(...times) : null;
}

/** The line under each stage: the one measured figure this node has for it. */
export interface Progress {
  label: string;
  value: string;
  status: string;
  tone: Tone;
}

/** Same order as `deriveStages`. Nothing here estimates a duration the node did not record. */
export function deriveProgress(s: ConsoleSnapshot, now: number): Progress[] {
  const unread = (label: string): Progress => ({
    label,
    value: "Unknown",
    status: "no current reading",
    tone: "warn",
  });
  const none = (label: string, status: string): Progress => ({
    label,
    value: "—",
    status,
    tone: "neutral",
  });

  const smt = current(s.smt);
  const feeds = current(s.shards)?.map((x) => current(s.checkpoints[x.shard_id]));
  const receipts = current(s.anchors);

  let signed: Progress;
  if (!feeds || feeds.includes(undefined)) {
    signed = unread("Newest signed");
  } else {
    const times = feeds.flatMap((c) => (c ? Number(c.signedAtUnix) * 1000 : []));
    signed =
      times.length > 0
        ? {
            label: "Newest signed",
            value: age(Math.max(...times), now),
            status: "signed",
            tone: "ok",
          }
        : none("Newest signed", "none yet");
  }

  let stamped: Progress;
  if (!receipts) {
    stamped = unread("Newest receipt");
  } else {
    const pending = oldestPending(receipts);
    if (pending !== null) {
      stamped = {
        label: "Longest wait",
        value: elapsed(now - pending),
        status: "pending in Bitcoin",
        tone: "warn",
      };
    } else if (receipts.length > 0) {
      stamped = {
        label: "Newest receipt",
        value: age(Math.max(...receipts.map((r) => parseUtc(r.submitted_at))), now),
        status: "none pending",
        tone: "neutral",
      };
    } else {
      stamped = none("Newest receipt", "none yet");
    }
  }

  return [
    smt
      ? {
          label: "Records",
          value: count(smt.leaf_count),
          status: smt.leaf_count > 0 ? "written" : "none yet",
          tone: smt.leaf_count > 0 ? "ok" : "neutral",
        }
      : unread("Records"),
    signed,
    stamped,
    none("Elapsed", "not tracked"),
  ];
}

/** `pass`: done. `stall`: the stage records are really waiting at. */
export type Flow = "pass" | "stall";

/**
 * Where the pipeline's light goes: across the finished stages, then to a stall
 * at the first pending one. It stops with no stall at a stage that is unread,
 * has no receipt, or is not tracked, because none of those is pending.
 */
export function deriveFlow(s: ConsoleSnapshot): (Flow | undefined)[] {
  const [committed, checkpoint, timestamp] = deriveStages(s);
  const flow: (Flow | undefined)[] = [undefined, undefined, undefined, undefined];
  if (committed.tone !== "ok") return flow;
  flow[0] = "pass";
  if (checkpoint.unread) return flow;
  if (checkpoint.tone !== "ok") {
    if (checkpoint.tone === "warn") flow[1] = "stall";
    return flow;
  }
  flow[1] = "pass";
  if (timestamp.unread) return flow;
  const stage = bitcoinStage(s);
  if (stage === "pending") flow[2] = "stall";
  else if (stage === "verified") flow[2] = "pass";
  return flow;
}

export function deriveStages(s: ConsoleSnapshot): Stage[] {
  const smt = current(s.smt);
  return [
    smt
      ? {
          title: "Committed",
          meaning: MEANING.committed,
          label: `${count(smt.leaf_count)} committed`,
          note: "Committed records cannot be changed or removed.",
          tone: smt.leaf_count > 0 ? "ok" : "neutral",
        }
      : unknown("Committed", MEANING.committed, "The state tree has no current reading."),
    checkpointStage(s),
    timestampStage(s),
    {
      title: "Public archive",
      meaning: MEANING.archive,
      label: "Not tracked here",
      note: "A valid receipt does not mean an archive accepted the entry.",
      tone: "neutral",
    },
  ];
}
