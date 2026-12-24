/**
 * useRedactionAudit — in-app offline verifier for the ADR-0048 V4 and V5
 * signed-Merkle redaction bundles (Phase 3).
 *
 * The recipient holds three things, all delivered out-of-band by the issuer:
 *   1. The redacted artifact file — its raw bytes drive revealed-segment
 *      reconstruction. (Also BLAKE3-hashed in-browser so the operator can see
 *      they loaded the file they think they did.)
 *   2. A bundle JSON — `{version, original_root, format, segment_count, recipient_id,
 *      segments, nullifier, signature_hex | slh_dsa, ...}`.
 *   3. The issuer's public key (hex) — the trust anchor the signature is
 *      checked against: Ed25519 for V4, SLH-DSA-SHA2-256s for V5.
 *
 * The audit is a SINGLE local cryptographic check — `verifyRedactionBundle`
 * (`lib/redactionBinding.ts`), which runs the V5 verifier for a bundle stating
 * `"version": 5` (what the producer mints) and the V4 verifier for one stating
 * `4`. Both are byte-for-byte ports of the canonical Rust encoders / the JS reference
 * verifier): structural rules + per-segment canonical-form rejects +
 * variable-depth fold == original_root + issuer signature (Ed25519, or
 * SLH-DSA for V5) + nullifier. No server round-trip and no Tauri IPC — the same code
 * runs in the desktop webview and the read-only Tor public_router web auditor.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { hashFile } from "../lib/blake3";
import { endsWithProof, splitEmbeddedProof } from "../lib/embeddedProof";
import { getRedactionIssuerKey, type RedactionIssuerKeyResponse } from "../lib/api";
import {
  verifyRedactionBundle,
  type SlhDsaBlock,
  type RedactionBundle,
  type RedactionSegment,
} from "../lib/redactionBinding";

export type RedactionAuditStage = "idle" | "hashing" | "ready" | "verifying" | "done" | "error";

// Mirrors FORMAT_TAGS in redactionBinding.ts, which is what actually certifies a
// bundle; this set only rejects an unknown tag early, with a clearer message
// than the verifier's. `pdf-textrun` is included since RFC-0001 made its leaf
// set a partition of the artifact, and `xml-word` since RFC-0002 step 2 landed
// its span arm. Both segmenters are default-on and wired into ingest dispatch,
// so refusing either here would reject evidence all three verifiers certify.
const FORMAT_TAGS = new Set([
  "pdf-object",
  "pdf-xref-stream",
  "text-line",
  "ooxml-part",
  "pdf-textrun",
  "xml-word",
  "ooxml-word",
]);

/**
 * Parse + minimally shape-check a dropped JSON object into a `RedactionBundle`. The
 * heavy cryptographic + canonical-form validation lives in
 * `verifyRedactionBundle`; this only rejects obviously-malformed JSON early so
 * the operator gets a clear message before the audit runs.
 */
export function parseRedactionBundle(raw: unknown): RedactionBundle {
  if (!raw || typeof raw !== "object") {
    throw new Error("Bundle must be a JSON object.");
  }
  const obj = raw as Record<string, unknown>;

  // Reject obvious legacy (V2 redaction_validity) bundles with a clear message.
  if (obj.circuit === "redaction_validity" || obj.proof_json || obj.proofJson) {
    throw new Error(
      "This looks like a legacy redaction_validity (V2) proof bundle. The " +
        "redaction scheme is now ADR-0048 V5 signed-Merkle — re-issue the bundle.",
    );
  }

  // ADR-0048: a V4 or V5 bundle states its version. The retired ADR-0030 V3
  // bundle stated none (or 3); step 8 removed its verifier.
  if (obj.version === undefined || obj.version === 3) {
    throw new Error(
      "This is a retired V3 redaction bundle (Pedersen and Poseidon), which is no " +
        "longer verified. Re-issue it as a V5 bundle.",
    );
  }
  if (obj.version !== 4 && obj.version !== 5) {
    throw new Error("Bundle 'version' must be 4 or 5.");
  }
  const isV5 = obj.version === 5;

  const format = obj.format;
  if (typeof format !== "string" || !FORMAT_TAGS.has(format)) {
    throw new Error(
      "Bundle is missing a valid 'format' tag (one of: pdf-object, " +
        "pdf-xref-stream, pdf-textrun, text-line, ooxml-part, xml-word, ooxml-word).",
    );
  }
  if (typeof obj.original_root !== "string") {
    throw new Error("Bundle is missing an 'original_root' string.");
  }
  if (typeof obj.recipient_id !== "string") {
    throw new Error("Bundle is missing a 'recipient_id' string.");
  }
  if (typeof obj.segment_count !== "number") {
    throw new Error("Bundle is missing a numeric 'segment_count'.");
  }
  if (!Array.isArray(obj.segments)) {
    throw new Error("Bundle is missing a 'segments' array.");
  }
  // V5 replaces the Ed25519 signature with an `slh_dsa` block; the verifier
  // checks the block's fields and refuses a bundle carrying both.
  const slh = obj.slh_dsa as Record<string, unknown> | undefined;
  // A present non-string signature_hex is kept out of the parsed bundle below,
  // so refuse it here; the verifier then sees what the bundle carried.
  if (obj.signature_hex !== undefined && typeof obj.signature_hex !== "string") {
    throw new Error("Bundle 'signature_hex' must be a string when present.");
  }
  if (isV5) {
    if (
      !slh ||
      typeof slh !== "object" ||
      typeof slh.suite !== "string" ||
      typeof slh.key_id_hex !== "string" ||
      typeof slh.signature_hex !== "string"
    ) {
      throw new Error(
        "V5 bundle is missing an 'slh_dsa' object with suite, key_id_hex and signature_hex.",
      );
    }
  } else if (typeof obj.signature_hex !== "string") {
    throw new Error("Bundle is missing a 'signature_hex' string.");
  }
  if (typeof obj.nullifier !== "string") {
    throw new Error("Bundle is missing a 'nullifier' string.");
  }

  return {
    version: obj.version as number,
    original_root: obj.original_root,
    format,
    segment_count: obj.segment_count,
    recipient_id: obj.recipient_id,
    segments: obj.segments as RedactionSegment[],
    nullifier: obj.nullifier,
    ...(typeof obj.signature_hex === "string" ? { signature_hex: obj.signature_hex } : {}),
    ...(slh === undefined ? {} : { slh_dsa: slh as unknown as SlhDsaBlock }),
    table_hash_hex: typeof obj.table_hash_hex === "string" ? obj.table_hash_hex : undefined,
    artifact_hex: typeof obj.artifact_hex === "string" ? obj.artifact_hex : undefined,
  };
}

export interface RedactionAuditState {
  stage: RedactionAuditStage;
  fileName: string | null;
  fileHash: string | null;
  fileProgress: number;
  bundleName: string | null;
  parsed: RedactionBundle | null;
  /** Issuer verifying key (hex) the signature is checked against: Ed25519 for
   *  a V4 bundle, the 64-byte SLH-DSA public key for a V5 one. */
  issuerPubkeyHex: string;
  /** `true` iff the key was auto-filled from this instance's `/redaction/issuer-key`
   *  (a convenience anchor) rather than typed/pasted by the auditor. */
  issuerKeyAutofilled: boolean;
  /** `true` iff `verifyRedactionBundle` accepted the (artifact, bundle, key). */
  verified: boolean | null;
  /** Failure reason from the verifier (when `verified === false`). */
  verifyReason: string | null;
  error: string | null;
}

const INITIAL: RedactionAuditState = {
  stage: "idle",
  fileName: null,
  fileHash: null,
  fileProgress: 0,
  bundleName: null,
  parsed: null,
  issuerPubkeyHex: "",
  issuerKeyAutofilled: false,
  verified: null,
  verifyReason: null,
  error: null,
};

/**
 * The key to pre-fill for a bundle from this instance's `/redaction/issuer-key`:
 * for a V5 bundle the pinned SLH-DSA key whose ID the bundle names (else the
 * current SLH-DSA key, which the verifier will then refuse as not pinned), and
 * otherwise the Ed25519 key.
 */
function autofillKey(r: RedactionIssuerKeyResponse, parsed: RedactionBundle | null): string {
  if (parsed?.version !== 5) return r.ed25519PubkeyHex;
  const keyId = parsed.slh_dsa?.key_id_hex;
  const pinned = (r.slhDsaTrustedKeys ?? []).find((k) => k.keyIdHex === keyId);
  return pinned?.publicKeyHex ?? r.slhDsa?.publicKeyHex ?? "";
}

function resolveStage(
  fileHash: string | null,
  parsed: RedactionBundle | null,
  current: RedactionAuditStage,
): RedactionAuditStage {
  if (current === "hashing" || current === "verifying" || current === "done") {
    return current;
  }
  if (fileHash && parsed) return "ready";
  return "idle";
}

export function useRedactionAudit() {
  const [state, setState] = useState<RedactionAuditState>(INITIAL);
  const parsedRef = useRef<RedactionBundle | null>(null);
  // Why the selected bundle was rejected. Picking the artifact or editing the
  // issuer key keeps it on screen; only another bundle or a reset clears it.
  const bundleErrorRef = useRef<string | null>(null);
  // Keep the dropped File handle so audit() can re-read its bytes without
  // holding ~MB of ArrayBuffer in component state.
  const fileRef = useRef<File | null>(null);
  // Whether `parsedRef` came out of the selected PDF rather than a bundle file.
  const bundleFromFileRef = useRef(false);
  const issuerKeyRef = useRef<string>("");
  // The `/redaction/issuer-key` response, and whether the field still holds a
  // value auto-filled from it (so loading a V5 bundle can swap in its key).
  const issuerResponseRef = useRef<RedactionIssuerKeyResponse | null>(null);
  const issuerAutofilledRef = useRef(false);
  // Per-slot request tokens — each new selection increments the counter, and
  // async completions check the token they started with before writing state.
  const fileReqId = useRef(0);
  const bundleReqId = useRef(0);
  // Any input change (file, bundle, issuer key, or reset) invalidates an
  // in-flight audit() so a slow verify can't write a stale verdict.
  const auditReqId = useRef(0);

  // Convenience: pre-fill the trust anchor with this instance's bundle-signing
  // public key (`GET /redaction/issuer-key`). Only fills an empty field and
  // never clobbers a value the auditor typed while the fetch was in flight. The
  // key is self-reported by the producing instance, so an auditor checking a
  // bundle from an untrusted source should overwrite it with an out-of-band key
  // (the field stays editable). Failures (no signing key / offline) are silent.
  useEffect(() => {
    let cancelled = false;
    getRedactionIssuerKey()
      .then((r) => {
        if (cancelled) return;
        issuerResponseRef.current = r;
        if (issuerKeyRef.current.trim().length > 0) return;
        const key = autofillKey(r, parsedRef.current);
        if (!key) return;
        issuerKeyRef.current = key;
        issuerAutofilledRef.current = true;
        auditReqId.current += 1;
        setState((prev) =>
          prev.issuerPubkeyHex.trim().length > 0
            ? prev
            : {
                ...prev,
                issuerPubkeyHex: key,
                issuerKeyAutofilled: true,
              },
        );
      })
      .catch(() => {
        /* endpoint unavailable / no signing key — leave the field empty */
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const reset = useCallback(() => {
    parsedRef.current = null;
    bundleErrorRef.current = null;
    fileRef.current = null;
    bundleFromFileRef.current = false;
    issuerKeyRef.current = "";
    issuerAutofilledRef.current = false;
    fileReqId.current += 1;
    bundleReqId.current += 1;
    auditReqId.current += 1;
    setState(INITIAL);
  }, []);

  /** Take `parsed` as the loaded bundle and re-pick the auto-filled key for it. */
  const loadBundle = useCallback((parsed: RedactionBundle) => {
    parsedRef.current = parsed;
    // Re-pick the auto-filled key for this bundle's version (and, for V5,
    // its key ID). A key the auditor typed is never replaced.
    const r = issuerResponseRef.current;
    const refill =
      r && (issuerAutofilledRef.current || issuerKeyRef.current.trim().length === 0)
        ? autofillKey(r, parsed)
        : null;
    // An empty refill (a V5 bundle, but this instance has no SLH-DSA key)
    // clears the field rather than leave an Ed25519 key in it.
    if (refill !== null) {
      issuerKeyRef.current = refill;
      issuerAutofilledRef.current = refill.length > 0;
    }
    setState((prev) => ({
      ...prev,
      parsed,
      ...(refill !== null
        ? { issuerPubkeyHex: refill, issuerKeyAutofilled: refill.length > 0 }
        : {}),
      stage: resolveStage(prev.fileHash, parsed, "idle"),
    }));
  }, []);

  const onFile = useCallback(
    async (file: File) => {
      fileRef.current = file;
      // A bundle read out of the previous PDF belongs to that PDF.
      const dropBundle = bundleFromFileRef.current;
      if (dropBundle) {
        bundleFromFileRef.current = false;
        parsedRef.current = null;
      }
      auditReqId.current += 1;
      const myReq = ++fileReqId.current;
      setState((prev) => ({
        ...prev,
        stage: "hashing",
        fileName: file.name,
        fileHash: null,
        fileProgress: 0,
        ...(dropBundle ? { parsed: null, bundleName: null } : {}),
        // A new file must not carry a stale verdict.
        verified: null,
        verifyReason: null,
        error: bundleErrorRef.current,
      }));
      try {
        const hash = await hashFile(file, (pct) => {
          if (fileReqId.current === myReq) {
            setState((prev) => ({ ...prev, fileProgress: pct }));
          }
        });
        if (fileReqId.current !== myReq) return;
        setState((prev) => ({
          ...prev,
          fileHash: hash,
          fileProgress: 100,
          stage: resolveStage(hash, parsedRef.current, "idle"),
        }));
        // The PDF may carry its own bundle. One the auditor picked takes precedence.
        if (parsedRef.current || bundleErrorRef.current || !(await endsWithProof(file))) return;
        const proof = splitEmbeddedProof(new Uint8Array(await file.arrayBuffer()));
        if (fileReqId.current !== myReq || parsedRef.current || bundleErrorRef.current) return;
        if (!proof) return;
        loadBundle(parseRedactionBundle(proof.bundle));
        bundleFromFileRef.current = true;
        setState((prev) => ({ ...prev, bundleName: "read from the PDF" }));
      } catch (e) {
        if (fileReqId.current !== myReq) return;
        setState((prev) => ({
          ...prev,
          stage: "error",
          error: e instanceof Error ? e.message : String(e),
        }));
      }
    },
    [loadBundle],
  );

  const onBundleFile = useCallback(
    async (file: File) => {
      parsedRef.current = null;
      bundleFromFileRef.current = false;
      bundleErrorRef.current = null;
      auditReqId.current += 1;
      const myReq = ++bundleReqId.current;
      setState((prev) => ({
        ...prev,
        bundleName: file.name,
        parsed: null,
        verified: null,
        verifyReason: null,
        error: null,
      }));
      try {
        const text = await file.text();
        if (bundleReqId.current !== myReq) return;
        loadBundle(parseRedactionBundle(JSON.parse(text)));
      } catch (e) {
        if (bundleReqId.current !== myReq) return;
        const message = e instanceof Error ? e.message : String(e);
        bundleErrorRef.current = message;
        setState((prev) => ({
          ...prev,
          stage: "error",
          error: message,
        }));
      }
    },
    [loadBundle],
  );

  const setIssuerPubkey = useCallback((hex: string) => {
    issuerKeyRef.current = hex;
    issuerAutofilledRef.current = false;
    auditReqId.current += 1;
    setState((prev) => ({
      ...prev,
      issuerPubkeyHex: hex,
      // A user edit is no longer the auto-filled value.
      issuerKeyAutofilled: false,
      // Changing the trust anchor invalidates any prior verdict.
      verified: null,
      verifyReason: null,
      error: bundleErrorRef.current,
    }));
  }, []);

  const audit = useCallback(async () => {
    const myReq = ++auditReqId.current;
    const parsed = parsedRef.current;
    const file = fileRef.current;
    const issuerHex = issuerKeyRef.current.trim();
    if (!parsed) return;
    if (!file) {
      setState((prev) => ({
        ...prev,
        stage: "error",
        error: "Load the redacted artifact file first.",
      }));
      return;
    }
    if (!issuerHex) {
      setState((prev) => ({
        ...prev,
        stage: "error",
        error:
          parsed.version === 5
            ? "Provide the issuer's SLH-DSA public key (hex) to verify the signature."
            : "Provide the issuer's Ed25519 public key (hex) to verify the signature.",
      }));
      return;
    }
    setState((prev) => ({
      ...prev,
      stage: "verifying",
      error: null,
      verified: null,
      verifyReason: null,
    }));
    try {
      const whole = new Uint8Array(await file.arrayBuffer());
      // The bundle binds the artifact alone, so set aside a proof the PDF carries.
      const bytes = splitEmbeddedProof(whole)?.artifact ?? whole;
      // Bail if the inputs changed while we were reading the file bytes.
      if (auditReqId.current !== myReq) return;
      // A V5 bundle verifies only under the SLH-DSA key in the field: the
      // auditor's pin, or the instance's pinned key auto-filled above.
      const { ok, reason } = verifyRedactionBundle(
        parsed,
        bytes,
        issuerHex,
        parsed.format,
        parsed.version === 5 ? [issuerHex] : [],
      );
      if (auditReqId.current !== myReq) return;
      setState((prev) => ({
        ...prev,
        stage: "done",
        verified: ok,
        verifyReason: ok ? null : (reason ?? "verification failed"),
      }));
    } catch (e) {
      if (auditReqId.current !== myReq) return;
      setState((prev) => ({
        ...prev,
        stage: "error",
        error: e instanceof Error ? e.message : String(e),
      }));
    }
  }, []);

  return {
    ...state,
    onFile,
    onBundleFile,
    setIssuerPubkey,
    audit,
    reset,
  };
}
