// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The verdict in plain words. The verdict-anchoring invariant (ADR-0052) holds
 * here too: VALID is never said without naming the checkpoint it rests on, and
 * a result that names none is UNANCHORED.
 */
import { parseUtc } from "./nodeConsole";
import type { VerdictState } from "./types";

export type VerdictWord = "VALID" | "UNANCHORED" | "INVALID" | "NOT FOUND";

export interface VerdictCopy {
  word: VerdictWord;
  /** What the word rests on, or what is missing. Always shown beside it. */
  basis: string;
  headline: string;
  meaning: string;
}

const field = (raw: unknown, name: string): unknown =>
  raw && typeof raw === "object" ? (raw as Record<string, unknown>)[name] : undefined;

/** Export presence, not a verification verdict; the caller must check a trusted pin. */
export function historyProofCopy(consistency: unknown): string {
  return consistency !== null && typeof consistency === "object" && !Array.isArray(consistency)
    ? "History consistency proof included. Verify against your trusted checkpoint pin."
    : "No history consistency proof in this export.";
}

export const shortRoot = (hex: string) =>
  hex.length > 16 ? `${hex.slice(0, 8)}…${hex.slice(-6)}` : hex;

/** The covering checkpoint's root, only from an answer that decided `verified`. */
export function anchorOf(state: Pick<VerdictState, "verdict" | "raw">): string | null {
  const root = field(state.raw, "snapshot_root");
  return state.verdict === "verified" && typeof root === "string" && root ? root : null;
}

/** `Dec 21, 2026`, in UTC. The node's own commit time, not an outside timestamp. */
function commitDate(raw: unknown): string | null {
  const at = field(raw, "timestamp");
  const ms = typeof at === "string" ? parseUtc(at) : NaN;
  return Number.isNaN(ms)
    ? null
    : new Date(ms).toLocaleDateString("en-US", { dateStyle: "medium", timeZone: "UTC" });
}

export function describeVerdict(
  state: Pick<VerdictState, "verdict" | "raw" | "source">,
): VerdictCopy {
  const subject = state.source === "file" ? "file" : "hash";
  if (state.verdict === "verified") {
    const date = commitDate(state.raw);
    const anchor = anchorOf(state);
    if (!anchor) {
      return {
        word: "UNANCHORED",
        basis: "no checkpoint named",
        headline: `This ${subject} is recorded, but its checkpoint was not named`,
        meaning:
          "The node reported a match without saying which signed checkpoint covers it, so there is nothing to check the match against.",
      };
    }
    return {
      word: "VALID",
      basis: `Included in signed checkpoint ${shortRoot(anchor)}`,
      headline: date
        ? `This ${subject} matches the record committed ${date}`
        : `This ${subject} matches a record in the ledger`,
      meaning:
        "This node checked the record's path to its signed checkpoint, and the checkpoint's signature. History consistency is a separate check. The date is this node's own; an outside timestamp is not checked here. Download the path evidence to check inclusion yourself.",
    };
  }
  if (state.verdict === "failed") {
    return {
      word: "INVALID",
      basis: "evidence contradicts its checkpoint",
      headline: "This record failed its check. Do not rely on it",
      meaning: `The ${subject} is in the ledger, but the stored evidence contradicts its checkpoint, or the checkpoint's signature is wrong. The fault is in the ledger's evidence; this does not show that your file changed.`,
    };
  }
  if (state.verdict === "pending") {
    // The receipt arrives before the checkpoint answer, which alone carries `status`.
    if (field(state.raw, "status") === undefined) {
      return {
        word: "UNANCHORED",
        basis: "checkpoint not checked",
        headline: `This ${subject} is in the ledger. Its checkpoint has not been checked`,
        meaning: "The node holds this record, but has not yet said whether a checkpoint covers it.",
      };
    }
    return {
      word: "UNANCHORED",
      basis: "no signed checkpoint covers it yet",
      headline: `This ${subject} is recorded, but not signed yet`,
      meaning:
        "The record is committed. Until a signed checkpoint covers it, there is no signed proof to check.",
    };
  }
  return {
    word: "NOT FOUND",
    basis: "no record with this hash",
    headline: `This ${subject} is not in this ledger`,
    meaning:
      "No record here has this exact hash. That does not show the file was changed: it may never have been committed, or may be in another ledger. A redacted copy has a different hash from its original: if the proof is not inside it, check it with its bundle under Audit a redaction.",
  };
}
