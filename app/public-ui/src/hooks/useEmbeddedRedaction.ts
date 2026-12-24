// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Check a dropped PDF that carries its own redaction proof. Runs in the browser,
 * under the redaction keys this node pins, never a key the PDF names.
 */
import { useEffect, useState } from "react";
import { getRedactionIssuerKey } from "../lib/api";
import { endsWithProof, splitEmbeddedProof } from "../lib/embeddedProof";
import { verifyRedactionBundle, type RedactionBundle } from "../lib/redactionBinding";
import { parseRedactionBundle } from "./useRedactionAudit";

export type EmbeddedRedaction =
  | { status: "checking" }
  | { status: "genuine"; bundle: RedactionBundle }
  /** The proof names a key this node does not pin, so nothing was decided. */
  | { status: "unknown-issuer"; keyId: string }
  /** The check could not run. */
  | { status: "unchecked"; reason: string }
  | { status: "rejected"; reason: string };

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

async function check(file: File): Promise<EmbeddedRedaction> {
  let artifact: Uint8Array;
  let bundle: RedactionBundle;
  const whole = new Uint8Array(await file.arrayBuffer());
  try {
    const proof = splitEmbeddedProof(whole);
    if (!proof) return { status: "rejected", reason: "the file changed while it was read" };
    artifact = proof.artifact;
    bundle = parseRedactionBundle(proof.bundle);
  } catch (e) {
    return { status: "rejected", reason: message(e) };
  }
  let pins;
  try {
    pins = (await getRedactionIssuerKey()).slhDsaTrustedKeys ?? [];
  } catch (e) {
    return { status: "unchecked", reason: message(e) };
  }
  const keyId = bundle.slh_dsa?.key_id_hex;
  if (!keyId) return { status: "rejected", reason: "the proof has no SLH-DSA signature" };
  if (!pins.some((k) => k.keyIdHex === keyId)) return { status: "unknown-issuer", keyId };
  const { ok, reason } = verifyRedactionBundle(
    bundle,
    artifact,
    "",
    bundle.format,
    pins.map((k) => k.publicKeyHex),
  );
  return ok
    ? { status: "genuine", bundle }
    : { status: "rejected", reason: reason ?? "verification failed" };
}

/** `null` for no file, or a file that does not end in a redaction proof. */
export function useEmbeddedRedaction(file: File | null): EmbeddedRedaction | null {
  const [found, setFound] = useState<{ file: File; result: EmbeddedRedaction } | null>(null);
  useEffect(() => {
    if (!file) return;
    let stale = false;
    const show = (result: EmbeddedRedaction) => {
      if (!stale) setFound({ file, result });
    };
    void (async () => {
      try {
        if (!(await endsWithProof(file))) return;
        show({ status: "checking" });
        show(await check(file));
      } catch (e) {
        show({ status: "unchecked", reason: message(e) });
      }
    })();
    return () => {
      stale = true;
    };
  }, [file]);
  // Tied to the file it was made for, so a new drop never shows an old answer.
  return found && found.file === file ? found.result : null;
}
