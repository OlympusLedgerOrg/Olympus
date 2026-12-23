// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/** Preview of the shareable proof card, and its export as a PNG. */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getAnchorReceipts, getMonitorProof } from "../lib/api";
import { downloadBlob } from "../lib/download";
import { CARD_HEIGHT, CARD_WIDTH, buildProofCard, cardSvg } from "../lib/proofCard";
import { getStoredApiKey } from "../lib/storage";
import type { VerdictState } from "../lib/types";
import { anchorOf } from "../lib/verdictCopy";

const dataUri = (svg: string) => `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;

async function renderPng(svg: string): Promise<Blob> {
  const image = new Image();
  image.src = dataUri(svg);
  await image.decode();
  const canvas = document.createElement("canvas");
  canvas.width = CARD_WIDTH * 2;
  canvas.height = CARD_HEIGHT * 2;
  const context = canvas.getContext("2d");
  if (!context) throw new Error("This window cannot draw images.");
  context.drawImage(image, 0, 0, canvas.width, canvas.height);
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error("The image could not be encoded."));
    }, "image/png");
  });
}

export default function ProofCard({
  verdict,
  fileName,
}: {
  verdict: VerdictState;
  /** Shown on the card only. It is not stored anywhere. */
  fileName: string | null;
}) {
  const [message, setMessage] = useState<string | null>(null);
  const hash = verdict.displayHash ?? "";
  const anchor = anchorOf(verdict);
  const enabled = anchor !== null;
  const witness = useQuery({
    queryKey: ["proof-card", "witness", hash, anchor],
    queryFn: () => getMonitorProof(hash),
    enabled,
    retry: false,
  });
  // Admin-only. Any other session leaves the timestamp line at "Not checked".
  const apiKey = getStoredApiKey();
  const receipts = useQuery({
    queryKey: ["proof-card", "receipts", hash, anchor],
    queryFn: () => getAnchorReceipts(apiKey),
    enabled: enabled && apiKey !== "",
    retry: false,
  });

  const card = buildProofCard(verdict, fileName, witness.data, receipts.data);
  if (!card) return null;
  const svg = cardSvg(card);
  const reading = witness.isLoading || receipts.isLoading;

  const exportImage = async () => {
    const name = `olympus-proof-${card.hash.slice(0, 12)}.png`;
    try {
      downloadBlob(await renderPng(svg), name);
      setMessage(`Exported ${name}`);
    } catch (e) {
      setMessage(`Export failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  return (
    <section className="side-panel proof-card" aria-label="Proof card">
      <img
        src={dataUri(svg)}
        width={CARD_WIDTH}
        height={CARD_HEIGHT}
        alt={`${card.title}. ${card.word}, ${card.basis}. ${card.rows.map((r) => r.join(": ")).join(". ")}.`}
      />
      <div className="proof-card-actions">
        <button
          type="button"
          className="ods-btn"
          disabled={reading}
          onClick={() => void exportImage()}
        >
          {reading ? "Reading status…" : "Export proof image"}
        </button>
        <p role="status">
          {message ??
            "The picture includes the file name shown. To let someone check it, also send the path evidence."}
        </p>
      </div>
    </section>
  );
}
