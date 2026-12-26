// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The shareable proof card: a picture of a verdict, never stronger than it.
 * It carries no link and no QR code: the verify page runs on the user's own
 * machine, so nobody they send the picture to could open it.
 */
import type { AnchorReceipt, MonitorProofResponse } from "./api";
import { currentReceipts, parseUtc, receiptStage, type ReceiptStage } from "./nodeConsole";
import type { VerdictState } from "./types";
import { anchorOf, describeVerdict, historyProofCopy, shortRoot } from "./verdictCopy";

export interface ProofCard {
  title: string;
  word: "VALID" | "UNANCHORED";
  basis: string;
  headline: string;
  hash: string;
  rows: [label: string, value: string][];
}

const day = (ms: number) =>
  new Date(ms).toLocaleDateString("en-US", { dateStyle: "medium", timeZone: "UTC" });

const BITCOIN: Record<ReceiptStage, string> = {
  pending: "Pending, not confirmed",
  stored: "None. Another timestamp service holds a receipt",
  attested: "Proof names a block this node has not checked",
  verified: "Confirmed in a Bitcoin block this node checked",
};
/** Strongest Bitcoin claim first; `stored` receipts never reach Bitcoin. */
const STRENGTH: ReceiptStage[] = ["verified", "attested", "pending", "stored"];

/** `receipts` is undefined when they could not be read, which is not "none". */
export function bitcoinStatus(
  checkpointId: string | null,
  receipts: AnchorReceipt[] | undefined,
): string {
  if (!receipts || !checkpointId) return "Not checked";
  const stages = currentReceipts(receipts)
    .filter((r) => r.checkpoint_id === checkpointId)
    .map(receiptStage);
  const best = STRENGTH.find((s) => stages.includes(s));
  return best ? BITCOIN[best] : "No receipt found";
}

/** `null` when there is nothing to show as a proof: not found, failed, or not yet answered. */
export function buildProofCard(
  state: VerdictState,
  fileName: string | null,
  witness?: MonitorProofResponse,
  receipts?: AnchorReceipt[],
): ProofCard | null {
  const raw = (state.raw ?? {}) as Record<string, unknown>;
  const { word, basis, headline } = describeVerdict(state);
  const hash = state.displayHash;
  if ((word !== "VALID" && word !== "UNANCHORED") || raw.status === undefined || !hash) return null;

  const anchor = anchorOf(state);
  // A newer checkpoint may cover the record by now; only the one the verdict names counts.
  const checkpoint =
    anchor && witness?.checkpoint.snapshotRoot.toLowerCase() === anchor.toLowerCase()
      ? witness.checkpoint
      : null;
  const committed = typeof raw.timestamp === "string" ? parseUtc(raw.timestamp) : NaN;
  return {
    title: fileName ?? "BLAKE3 hash",
    word,
    basis,
    headline,
    hash,
    rows: [
      ["Committed", Number.isNaN(committed) ? "Unknown" : `${day(committed)} (node's clock)`],
      [
        "Checkpoint",
        !anchor
          ? "No signed checkpoint covers it yet"
          : checkpoint
            ? `${shortRoot(anchor)}, signed ${day(Number(checkpoint.signedAtUnix) * 1000)}`
            : shortRoot(anchor),
      ],
      ["History consistency", historyProofCopy(null)],
      [
        "External timestamp (Bitcoin)",
        anchor
          ? bitcoinStatus(checkpoint?.checkpointId ?? null, receipts)
          : "None. There is no checkpoint to timestamp",
      ],
    ],
  };
}

const escapeXml = (s: string) =>
  s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0).toString()};`).replace(/\p{Cc}/gu, " ");

/** Shortens in the middle, so a file's extension survives. */
const clip = (s: string, max: number) => {
  const chars = [...s];
  return chars.length <= max
    ? s
    : `${chars.slice(0, max - 13).join("")}…${chars.slice(-12).join("")}`;
};

/** Greedy wrap; the card's own sentences only, so words are short. */
function wrap(text: string, max: number): string[] {
  const lines = [""];
  for (const word of text.split(" ")) {
    const next = `${lines[lines.length - 1]} ${word}`.trim();
    if (next.length <= max) lines[lines.length - 1] = next;
    else lines.push(word);
  }
  return lines;
}

export const CARD_WIDTH = 1000;
export const CARD_HEIGHT = 660;

/** A self-contained SVG: no external font, image or link. */
export function cardSvg(card: ProofCard): string {
  const tone = card.word === "VALID" ? "#4be36f" : "#f5a524";
  const text = (x: number, y: number, size: number, fill: string, body: string, extra = "") =>
    `<text x="${x.toString()}" y="${y.toString()}" font-size="${size.toString()}" fill="${fill}" ${extra}>${escapeXml(body)}</text>`;
  const mono = 'font-family="Consolas, Menlo, monospace"';
  const headline = wrap(card.headline, 58);
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${CARD_WIDTH.toString()}" height="${CARD_HEIGHT.toString()}" viewBox="0 0 ${CARD_WIDTH.toString()} ${CARD_HEIGHT.toString()}" font-family="Inter, 'Segoe UI', Helvetica, Arial, sans-serif">`,
    `<rect width="100%" height="100%" fill="#050a07"/>`,
    `<rect x="16" y="16" width="968" height="628" rx="18" fill="#08110c" stroke="${tone}" stroke-width="2"/>`,
    text(52, 70, 20, "#4be36f", "OLYMPUS_PROTOCOL", `${mono} letter-spacing="4"`),
    text(52, 132, 34, "#ffffff", clip(card.title, 48), 'font-weight="600"'),
    ...headline.map((l, i) => text(52, 178 + i * 32, 25, "#dcebe0", l)),
    text(52, 262, 24, tone, card.word, 'font-weight="700"'),
    text(52, 292, 19, tone, card.basis),
    `<line x1="52" y1="318" x2="948" y2="318" stroke="#24452f"/>`,
    text(52, 354, 18, "#9db8a5", "BLAKE3"),
    text(270, 354, 18, "#ffffff", card.hash.slice(0, 32), mono),
    text(270, 380, 18, "#ffffff", card.hash.slice(32), mono),
    ...card.rows.flatMap(([label, value], i) => [
      text(52, 418 + i * 36, 18, "#9db8a5", label),
      text(305, 418 + i * 36, 18, "#ffffff", value),
    ]),
    text(
      52,
      592,
      16,
      "#9db8a5",
      "Checked by the node that holds this record. This picture is a summary,",
    ),
    text(52, 615, 16, "#9db8a5", "not proof: check the path evidence file to confirm it yourself."),
    "</svg>",
  ].join("");
}
