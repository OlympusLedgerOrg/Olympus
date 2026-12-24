// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Read a redaction bundle back out of the redacted PDF that carries it. The
 * writer, and the layout, are in `src-tauri/src/api/redaction/embedded.rs`.
 *
 * Finding a proof says nothing about whether it is genuine: the caller still runs
 * `verifyRedactionBundle` over `artifact` with a key it trusts.
 */
import { base64ToBytes, bytesToBase64 } from "./bytes";

const HEADER = "\n%OLYMPUS-REDACTION-PROOF-V1 ";
const FOOTER = "%OLYMPUS-REDACTION-PROOF-END\nstartxref\n";
const FOOTER_RE = /%OLYMPUS-REDACTION-PROOF-END\nstartxref\n(\d{1,10})\n%%EOF\n$/;
/** Longer than the longest footer. */
const TAIL = 80;

export interface EmbeddedProof {
  /** The redacted PDF as the bundle binds it, without the appended proof. */
  artifact: Uint8Array;
  /** The bundle, parsed as JSON and not checked any further. */
  bundle: unknown;
}

const latin1 = (bytes: Uint8Array) => {
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    out += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return out;
};

const changed = () =>
  new Error("The proof inside this PDF is damaged, or the PDF was changed after it was redacted.");

/** Whether `file` ends the way a PDF carrying its proof does. Reads only the tail. */
export async function endsWithProof(file: File): Promise<boolean> {
  const tail = file.slice(Math.max(0, file.size - TAIL));
  return FOOTER_RE.test(latin1(new Uint8Array(await tail.arrayBuffer())));
}

/** Offset of the last `needle` in `bytes`, or -1. */
function lastIndexOf(bytes: Uint8Array, needle: string): number {
  const codes = Array.from(needle, (c) => c.charCodeAt(0));
  for (let i = bytes.length - codes.length; i >= 0; i--) {
    if (codes.every((c, j) => bytes[i + j] === c)) return i;
  }
  return -1;
}

/**
 * Split a PDF from the proof appended to it; `null` when it carries none.
 * Throws unless the file is exactly what the writer would have produced from the
 * two parts, so that nothing the bundle does not cover can hide in between, and
 * the closing `startxref` opens the same document as the artifact's own.
 */
export function splitEmbeddedProof(bytes: Uint8Array): EmbeddedProof | null {
  const footer = FOOTER_RE.exec(latin1(bytes.subarray(-TAIL)));
  if (!footer) return null;
  const at = lastIndexOf(bytes, HEADER);
  if (at < 0) throw changed();
  const artifact = bytes.subarray(0, at);

  const own = lastIndexOf(artifact, "startxref");
  const inner =
    own < 0
      ? null
      : /^startxref[\t\n\f\r ]*(\d{1,10})[\t\n\f\r ]*%%EOF/.exec(
          latin1(artifact.subarray(own, own + TAIL)),
        );
  if (inner?.[1] !== footer[1]) throw changed();

  const text = latin1(bytes.subarray(at));
  const start = text.indexOf("\n", HEADER.length) + 1;
  const encoded = text.slice(start, text.length - footer[0].length).replace(/[%\n]/g, "");
  let json: Uint8Array;
  let bundle: unknown;
  try {
    json = base64ToBytes(encoded);
    bundle = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(json));
  } catch {
    throw changed();
  }
  const lines = (bytesToBase64(json).match(/.{1,76}/g) ?? []).map((l) => `%${l}\n`).join("");
  const rebuilt = `${HEADER}${at}\n${lines}${FOOTER}${footer[1]}\n%%EOF\n`;
  if (rebuilt !== text) throw changed();
  return { artifact, bundle };
}
