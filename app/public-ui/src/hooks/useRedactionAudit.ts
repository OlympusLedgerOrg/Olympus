/**
 * useRedactionAudit — in-app offline verifier for the ADR-0030 V3 and ADR-0048
 * V4 signed-Merkle redaction bundles (Phase 3).
 *
 * The recipient holds three things, all delivered out-of-band by the issuer:
 *   1. The redacted artifact file — its raw bytes drive revealed-segment
 *      reconstruction. (Also BLAKE3-hashed in-browser so the operator can see
 *      they loaded the file they think they did.)
 *   2. A bundle JSON — `{version?, original_root, format, segment_count, recipient_id,
 *      segments, nullifier, signature_hex, ...}`.
 *   3. The issuer's Ed25519 public key (hex) — the trust anchor the signature
 *      is checked against.
 *
 * The audit is a SINGLE local cryptographic check — `verifyRedactionBundle`
 * (`lib/redactionBinding.ts`), which runs the V4 verifier for a bundle stating
 * `"version": 4` (what the producer mints since ADR-0048 step 7) and the V3
 * verifier for one stating no version. Both are byte-for-byte ports of the canonical Rust
 * encoders / the JS reference verifier): structural rules + per-segment
 * canonical-form rejects + variable-depth fold == original_root + Ed25519
 * signature + nullifier. No server round-trip and no Tauri IPC — the same code
 * runs in the desktop webview and the read-only Tor public_router web auditor.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { hashFile } from "../lib/blake3";
import { getRedactionIssuerKey } from "../lib/api";
import { verifyRedactionBundle, type V3Bundle, type V3Segment } from "../lib/redactionBinding";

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
]);

/**
 * Parse + minimally shape-check a dropped JSON object into a `V3Bundle`. The
 * heavy cryptographic + canonical-form validation lives in
 * `verifyRedactionBundle`; this only rejects obviously-malformed JSON early so
 * the operator gets a clear message before the audit runs.
 */
function parseV3Bundle(raw: unknown): V3Bundle {
  if (!raw || typeof raw !== "object") {
    throw new Error("Bundle must be a JSON object.");
  }
  const obj = raw as Record<string, unknown>;

  // Reject obvious legacy (V2 redaction_validity) bundles with a clear message.
  if (obj.circuit === "redaction_validity" || obj.proof_json || obj.proofJson) {
    throw new Error(
      "This looks like a legacy redaction_validity (V2) proof bundle. The " +
        "redaction scheme is now ADR-0030 V3 signed-Merkle — re-issue the bundle.",
    );
  }

  // ADR-0048 step 7: a V4 bundle states its version; a V3 one states none.
  if (obj.version !== undefined && obj.version !== 3 && obj.version !== 4) {
    throw new Error("Bundle 'version' must be 3 or 4 when present.");
  }

  const format = obj.format;
  if (typeof format !== "string" || !FORMAT_TAGS.has(format)) {
    throw new Error(
      "Bundle is missing a valid 'format' tag (one of: pdf-object, " +
        "pdf-xref-stream, pdf-textrun, text-line, ooxml-part, xml-word).",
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
  if (typeof obj.signature_hex !== "string") {
    throw new Error("Bundle is missing a 'signature_hex' string.");
  }
  if (typeof obj.nullifier !== "string") {
    throw new Error("Bundle is missing a 'nullifier' string.");
  }

  return {
    ...(obj.version === undefined ? {} : { version: obj.version as number }),
    original_root: obj.original_root,
    format,
    segment_count: obj.segment_count,
    recipient_id: obj.recipient_id,
    segments: obj.segments as V3Segment[],
    nullifier: obj.nullifier,
    signature_hex: obj.signature_hex,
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
  parsed: V3Bundle | null;
  /** Issuer Ed25519 verifying key (hex) the signature is checked against. */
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

function resolveStage(
  fileHash: string | null,
  parsed: V3Bundle | null,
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
  const parsedRef = useRef<V3Bundle | null>(null);
  // Keep the dropped File handle so audit() can re-read its bytes without
  // holding ~MB of ArrayBuffer in component state.
  const fileRef = useRef<File | null>(null);
  const issuerKeyRef = useRef<string>("");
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
        if (cancelled || issuerKeyRef.current.trim().length > 0) return;
        issuerKeyRef.current = r.ed25519PubkeyHex;
        auditReqId.current += 1;
        setState((prev) =>
          prev.issuerPubkeyHex.trim().length > 0
            ? prev
            : {
                ...prev,
                issuerPubkeyHex: r.ed25519PubkeyHex,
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
    fileRef.current = null;
    issuerKeyRef.current = "";
    fileReqId.current += 1;
    bundleReqId.current += 1;
    auditReqId.current += 1;
    setState(INITIAL);
  }, []);

  const onFile = useCallback(async (file: File) => {
    fileRef.current = file;
    auditReqId.current += 1;
    const myReq = ++fileReqId.current;
    setState((prev) => ({
      ...prev,
      stage: "hashing",
      fileName: file.name,
      fileHash: null,
      fileProgress: 0,
      // A new file must not carry a stale verdict.
      verified: null,
      verifyReason: null,
      error: null,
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
    } catch (e) {
      if (fileReqId.current !== myReq) return;
      setState((prev) => ({
        ...prev,
        stage: "error",
        error: e instanceof Error ? e.message : String(e),
      }));
    }
  }, []);

  const onBundleFile = useCallback(async (file: File) => {
    parsedRef.current = null;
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
      const parsed = parseV3Bundle(JSON.parse(text));
      parsedRef.current = parsed;
      setState((prev) => ({
        ...prev,
        parsed,
        stage: resolveStage(prev.fileHash, parsed, "idle"),
      }));
    } catch (e) {
      if (bundleReqId.current !== myReq) return;
      setState((prev) => ({
        ...prev,
        stage: "error",
        error: e instanceof Error ? e.message : String(e),
      }));
    }
  }, []);

  const setIssuerPubkey = useCallback((hex: string) => {
    issuerKeyRef.current = hex;
    auditReqId.current += 1;
    setState((prev) => ({
      ...prev,
      issuerPubkeyHex: hex,
      // A user edit is no longer the auto-filled value.
      issuerKeyAutofilled: false,
      // Changing the trust anchor invalidates any prior verdict.
      verified: null,
      verifyReason: null,
      error: null,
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
        error: "Provide the issuer's Ed25519 public key (hex) to verify the signature.",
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
      const bytes = new Uint8Array(await file.arrayBuffer());
      // Bail if the inputs changed while we were reading the file bytes.
      if (auditReqId.current !== myReq) return;
      const { ok, reason } = verifyRedactionBundle(parsed, bytes, issuerHex, parsed.format);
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
